//! Prints and weighs for callers and people: each passed to the station that offers the device,
//! down the connection the station dialled, and answered with what the station answered.
//!
//! A print is recorded before it is sent, as a `DeviceTask` with its `PrintJob`, placed where the
//! credential that sent it acts, so that a repeat of the sender's job id prints nothing a second
//! time: a job the station reported sent is answered from the record, and any other is sent
//! again under the record's id, which the station's journal knows. No job waits on anything but
//! this server and the station: a station that is not connected is refused the job, and the
//! caller repeats it once the station is back.
//!
//! Released v1 stations keep their limited transport approvals. For v2 the credential acts for
//! this registry's hosted application, and the server carries that application through each step:
//! it finds the grant of the device's station for that application, by the station's key and the
//! application together (`registrations::open_for`), before it checks the grant's placement; it
//! records the job with the application's `ForApplication`, and looks a job's id up among that
//! application's jobs in the placement, so that one application's caller never receives another's
//! report under a shared id, nor a conflict with an id only another used; and it signs the job
//! whole with the application's key, once, and sends it to the station as it signed it
//! (`koinon_pylon_protocol::authority::sign_request`).

use std::sync::Arc;

use ankurah::{
    model::Mutable,
    property::{PropertyError, Ref},
    Context, EntityId, View,
};
use ankurah_commons::property::Timestamp;
use koinon_commons::devices::{DeviceView, PrinterView, ScaleView, StationView};
use koinon_pylon_model::{
    jobs::{DeviceTask, DeviceTaskView, PrintJob, PrintJobView, TaskState},
    registry::{ScopeMember, ScopeMemberView},
};
use koinon_pylon_protocol::{
    rest::{ApiError, ApiErrorCode, PrintRequest, WeighRequest},
    JobFailure, JobReport, Refusal, Reply, RequestToStation, Weight,
};
use tracing::{error, warn};

use crate::{
    reach::ScopeGraph,
    records::{component, get, is_closed, now, query, sha256_hex, stage, StoreError},
    registry::registrations,
    stations::{ask, AskError, ConnectedStations},
};

/// Passes prints and weighs to stations.
pub(crate) struct Dispatch {
    context: Context,
    connected: Arc<ConnectedStations>,
    registry: Arc<crate::registry::hosting::RegistryIdentity>,
    /// Held while a job id is looked up and its job recorded, so that two requests under one id
    /// at once make one job.
    recording: tokio::sync::Mutex<()>,
}

/// A device a credential reaches.
struct Reached {
    device: DeviceView,
    /// Where the credential acts for this device: of its placements, the one the device's
    /// station serves.
    placement: ScopeMember,
    /// The text of the key of the device's station, whose connection the request goes down.
    station_key: String,
    grant: Option<EntityId>,
    station: EntityId,
}

impl Dispatch {
    pub fn new(context: Context, connected: Arc<ConnectedStations>, registry: Arc<crate::registry::hosting::RegistryIdentity>) -> Self {
        Dispatch { context, connected, registry, recording: tokio::sync::Mutex::new(()) }
    }

    /// Prints a document for a credential that acts through `placements`.
    pub async fn print(&self, placements: &[ScopeMember], request: PrintRequest) -> Result<JobReport, ApiError> {
        let reached = self.reach(placements, &request.device).await?;
        let Some(printer) = component::<PrinterView>(reached.device.entity()).map_err(internal)? else {
            return Err(failure(ApiErrorCode::Unsupported, "The device is not a printer."));
        };
        let formats = printer.document_formats().map_err(internal)?;
        if !formats.contains(request.document_format.as_str()) {
            let listed: Vec<&str> = formats.types().iter().map(|format| format.as_str()).collect();
            let message = format!("The printer does not take {}; it takes {}.", request.document_format, listed.join(", "));
            return Err(failure(ApiErrorCode::Unsupported, message));
        }
        let (task, connection) = match self.record(&reached, &request).await? {
            Recorded::Sent(report) => return Ok(report),
            Recorded::ToSend { task, connection } => (task, connection),
        };
        let answer = if connection.alpn() == koinon_pylon_protocol::ALPN_2 {
            use sha2::{Digest, Sha256};
            let asked = koinon_pylon_protocol::Asked::Print(koinon_pylon_protocol::AskedPrint {
                job: task.to_base64(),
                device: reached.device.id(),
                name: request.name.clone(),
                asked_by: request.asked_by.clone(),
                document_format: request.document_format.clone(),
                copies: request.copies,
                document_sha256: Sha256::digest(&request.document).into(),
                document_len: request.document.len() as u64,
            });
            let signed = self.signed(&reached, &asked)?;
            crate::stations::ask_v2::<JobReport>(
                &connection,
                &koinon_pylon_protocol::RequestFromRegistry::Job(signed),
                Some(&request.document),
            )
            .await
        } else {
            let print = RequestToStation::Print {
                job: task.to_base64(),
                device: reached.device.id().to_base64(),
                name: request.name,
                asked_by: request.asked_by,
                document_format: request.document_format,
                copies: request.copies,
                document: request.document,
            };
            ask::<JobReport>(&connection, &print).await
        };
        match answer {
            Ok(Reply::Answer(report)) => {
                self.report(task, &report).await?;
                Ok(report)
            }
            Ok(Reply::NotUnderstood { .. }) => Err(failure(ApiErrorCode::Unsupported, "The station does not understand this request.")),
            Ok(Reply::Refusal(refusal)) => {
                self.refused(task, &refusal.code.to_string(), &refusal.message).await?;
                Err(passed_on(refusal))
            }
            Err(error @ (AskError::NotAsked(_) | AskError::TooLong(_))) => {
                // Nothing reached the station, so the job is known not to have printed.
                self.refused(task, "not_sent", &error.to_string()).await?;
                Err(not_sent(error))
            }
            Err(error) => {
                warn!(job = %task.to_base64(), %error, "a print's answer did not come back from its station");
                Err(failure(
                    ApiErrorCode::InternalFailure,
                    "The station's answer was lost, so the job may or may not have printed. Repeat the request under the same job id: it prints at most once.",
                ))
            }
        }
    }

    /// Reads a scale for a credential that acts through `placements`.
    pub async fn weigh(&self, placements: &[ScopeMember], request: WeighRequest) -> Result<Weight, ApiError> {
        let reached = self.reach(placements, &request.device).await?;
        if component::<ScaleView>(reached.device.entity()).map_err(internal)?.is_none() {
            return Err(failure(ApiErrorCode::Unsupported, "The device is not a scale."));
        }
        let connection = self.connection(&reached)?;
        let answer = if connection.alpn() == koinon_pylon_protocol::ALPN_2 {
            let signed = self.signed(&reached, &koinon_pylon_protocol::Asked::Weigh { device: reached.device.id() })?;
            crate::stations::ask_v2::<Weight>(&connection, &koinon_pylon_protocol::RequestFromRegistry::Job(signed), None).await
        } else {
            ask::<Weight>(&connection, &RequestToStation::Weigh { device: reached.device.id().to_base64() }).await
        };
        match answer {
            Ok(Reply::Answer(weight)) => Ok(weight),
            Ok(Reply::Refusal(refusal)) => Err(passed_on(refusal)),
            Ok(Reply::NotUnderstood { .. }) => Err(failure(ApiErrorCode::Unsupported, "The station does not understand this request.")),
            Err(error @ (AskError::NotAsked(_) | AskError::TooLong(_))) => Err(not_sent(error)),
            Err(error) => {
                Err(failure(ApiErrorCode::InternalFailure, format!("The station's reading was lost: {error}. Repeat the request.")))
            }
        }
    }

    /// The device `device` names, when its station is registered here and serves under its
    /// registration, as the listing shows it, and the station serves a credential acting through
    /// `placements`. A device the credential does not reach is refused as one the server does not
    /// hold, so that a refusal says nothing of other scopes.
    async fn reach(&self, placements: &[ScopeMember], device: &str) -> Result<Reached, ApiError> {
        let no_device = || failure(ApiErrorCode::NotFound, "No device you reach has this id.");
        let id = EntityId::from_base64(device).map_err(|_| failure(ApiErrorCode::BadRequest, format!("{device:?} is no device's id.")))?;
        let device = get::<DeviceView>(&self.context, id).await.map_err(internal)?.ok_or_else(no_device)?;
        if is_closed(device.entity()).map_err(internal)? {
            return Err(no_device());
        }
        let station = device.station().map_err(internal)?.id();
        let station = get::<StationView>(&self.context, station).await.map_err(internal)?.ok_or_else(no_device)?;
        let key = station.public_key().map_err(internal)?.text();
        let not_signed_in = || failure(ApiErrorCode::NotFound, "The device's station is not signed in to this server.");
        let registration = match registrations::open_for(&self.context, &key, self.registry.principal).await.map_err(internal)? {
            Some(registration) => registration,
            None => {
                if registrations::was_registered_for(&self.context, station.id(), self.registry.principal).await.map_err(internal)?
                    || self.connected.connection(&key).is_some_and(|connection| connection.alpn() == koinon_pylon_protocol::ALPN_2)
                {
                    return Err(not_signed_in());
                }
                registrations::open_for_key(&self.context, &key).await.map_err(internal)?.ok_or_else(not_signed_in)?
            }
        };
        if registration.station != station.id() {
            return Err(not_signed_in());
        }
        if !registrations::serves_under(&station, &registration).map_err(internal)? {
            return Err(no_device());
        }
        let graph = ScopeGraph::load(&self.context).await.map_err(internal)?;
        let placement = graph.serving(placements, &registration.placement).ok_or_else(no_device)?.clone();
        Ok(Reached { device, placement, station_key: key, grant: registration.grant, station: station.id() })
    }

    fn signed(
        &self,
        reached: &Reached,
        asked: &koinon_pylon_protocol::Asked,
    ) -> Result<koinon_pylon_protocol::authority::SignedRequest, ApiError> {
        let grant =
            reached.grant.ok_or_else(|| failure(ApiErrorCode::NotAuthorized, "The station has not granted this application access."))?;
        koinon_pylon_protocol::authority::sign_request(
            asked,
            self.registry.principal,
            grant,
            reached.station,
            now().unix_millis() + 60_000,
            &self.registry.key,
        )
        .map_err(|error| internal(StoreError::Invariant(error.to_string())))
    }

    /// The connection of the reached station, which the server asks
    /// only once the request has passed every check of its own, so that a caller hears of a
    /// request it must change before it hears that the station is away.
    fn connection(&self, reached: &Reached) -> Result<iroh::endpoint::Connection, ApiError> {
        let connection = self.connected.connection(&reached.station_key).ok_or_else(|| {
            failure(
                ApiErrorCode::StationNotConnected,
                "The device's station is not connected to the server now, so nothing was done. Repeat the request once it is.",
            )
        })?;
        // Check the actual selected connection: a reconnect can change its protocol after
        // reach selected the registration. Neither kind of approval authorizes the other wire.
        if (connection.alpn() == koinon_pylon_protocol::ALPN_2) != reached.grant.is_some() {
            return Err(failure(ApiErrorCode::NotAuthorized, "The station's connection does not match its approved registration."));
        }
        Ok(connection)
    }

    /// Records the print `request` as a job, or finds the job its id already names. A job the
    /// station reported sent is answered from the record, whether or not the station is connected
    /// now; any other job is recorded, or sent again, only while it is.
    async fn record(&self, reached: &Reached, request: &PrintRequest) -> Result<Recorded, ApiError> {
        let document_hash = sha256_hex(&request.document);
        let copies = i64::from(request.copies.get());
        let _recording = self.recording.lock().await;
        if let Some((task, print)) = self.job(&request.job_id, &reached.placement).await.map_err(internal)? {
            let same = task.device().map_err(internal)?.id() == reached.device.id()
                && print.document_format().map_err(internal)? == request.document_format
                && print.copies().map_err(internal)? == copies
                && print.document_hash().map_err(internal)? == document_hash;
            if !same {
                let message = format!("The job id {:?} names an earlier job that asked for something else.", request.job_id);
                return Err(failure(ApiErrorCode::BadRequest, message));
            }
            return match task.state().map_err(internal)? {
                TaskState::Sent => Ok(Recorded::Sent(job_report(&task).map_err(internal)?)),
                TaskState::Accepted | TaskState::Failed => Ok(Recorded::ToSend { task: task.id(), connection: self.connection(reached)? }),
            };
        }
        let connection = self.connection(reached)?;
        let job = DeviceTask {
            device: Ref::new(reached.device.id()),
            job_id: request.job_id.clone(),
            name: request.name.clone(),
            asked_by: request.asked_by.clone(),
            state: TaskState::Accepted,
            failure_code: None,
            failure_message: None,
            accepted: now(),
            finished: None,
            // The station names the job it makes in CUPS in its own journal.
            cups_job: None,
        };
        let transaction = self.context.begin();
        let task = transaction.create(&job).await.map_err(internal)?;
        let print = PrintJob { document_format: request.document_format.clone(), copies, document_hash };
        stage(&self.context, task.entity(), &print).await.map_err(internal)?;
        stage(&self.context, task.entity(), &reached.placement).await.map_err(internal)?;
        stage(&self.context, task.entity(), &koinon_commons::authority::ForApplication { application: self.registry.principal.into() })
            .await
            .map_err(internal)?;
        let id = task.id();
        transaction.commit().await.map_err(internal)?;
        Ok(Recorded::ToSend { task: id, connection })
    }

    /// The job that `job_id` names within `placement`, with its print: under koinon/pylon/1,
    /// where the server hosts no application and the placement is the whole of a job id's
    /// namespace.
    async fn job(&self, job_id: &str, placement: &ScopeMember) -> Result<Option<(DeviceTaskView, PrintJobView)>, StoreError> {
        let scope = placement.scope.id().into();
        let selection = query("job_id = ? AND scope = ? AND application = ?", [job_id.into(), scope, self.registry.principal.into()])?;
        let mut found: Vec<(DeviceTaskView, PrintJobView, ScopeMemberView, koinon_commons::authority::ForApplicationView)> =
            self.context.fetch(selection).await?;
        Ok(found.pop().map(|(task, print, _, _)| (task, print)))
    }

    /// Records the report a station gave of the job `task`.
    async fn report(&self, task: EntityId, report: &JobReport) -> Result<(), ApiError> {
        let recorded = async {
            let transaction = self.context.begin();
            let job = transaction.get::<DeviceTask>(&task).await?;
            let failure = report.failure.as_ref();
            job.state()?.set(&report.state)?;
            job.failure_code()?.set(&failure.map(|failure| failure.code.clone()))?;
            job.failure_message()?.set(&failure.map(|failure| failure.message.clone()))?;
            job.accepted()?.set(&Timestamp::from_unix_millis(report.accepted_ms))?;
            job.finished()?.set(&report.finished_ms.map(Timestamp::from_unix_millis))?;
            transaction.commit().await?;
            Ok::<_, StoreError>(())
        };
        recorded.await.map_err(internal)
    }

    /// Records that the job `task` was not taken: the station refused it, or it did not reach the
    /// station. A repeat of it tries again.
    async fn refused(&self, task: EntityId, code: &str, message: &str) -> Result<(), ApiError> {
        let at = now().unix_millis();
        let failure = JobFailure { code: code.to_owned(), message: message.to_owned() };
        self.report(task, &JobReport { state: TaskState::Failed, failure: Some(failure), accepted_ms: at, finished_ms: Some(at) }).await
    }
}

/// A print request's job, as the server finds it.
enum Recorded {
    /// The station reported the job sent; the repeat is answered with its report.
    Sent(JobReport),
    /// The job, by the id of the server's record, is to be sent down the station's connection.
    ToSend { task: EntityId, connection: iroh::endpoint::Connection },
}

/// The report of a job as the server's record holds it. The record keeps a failure's code and
/// message together, so a code without its message is a record that does not read.
fn job_report(task: &DeviceTaskView) -> Result<JobReport, StoreError> {
    let failure = match task.failure_code()? {
        Some(code) => Some(JobFailure { code, message: task.failure_message()?.ok_or(PropertyError::Missing)? }),
        None => None,
    };
    Ok(JobReport {
        state: task.state()?,
        failure,
        accepted_ms: task.accepted()?.unix_millis(),
        finished_ms: task.finished()?.map(|finished| finished.unix_millis()),
    })
}

fn failure(code: ApiErrorCode, message: impl Into<String>) -> ApiError {
    ApiError { code, message: message.into() }
}

/// A station's refusal, passed on unchanged.
fn passed_on(refusal: Refusal) -> ApiError {
    ApiError { code: refusal.code.into(), message: refusal.message }
}

/// A request that never reached the station.
fn not_sent(error: AskError) -> ApiError {
    match error {
        AskError::TooLong(_) => failure(ApiErrorCode::BadRequest, format!("The request is too long to send to a station: {error}.")),
        _ => failure(
            ApiErrorCode::StationNotConnected,
            format!("The device's station is not connected to the server now, so nothing was done: {error}."),
        ),
    }
}

/// The failure of a request the server failed at its own part of, which it logs.
fn internal(error: impl Into<StoreError>) -> ApiError {
    let error = error.into();
    error!(%error, "the server failed to carry out a print or a weigh");
    failure(
        ApiErrorCode::InternalFailure,
        "The server failed at its own part, so the request may or may not have taken effect. Repeat it as it was.",
    )
}
