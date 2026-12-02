use crate::jobs::CupsJob;
use ankurah::{property::Ref, Component};
use ankurah_commons::property::Timestamp;
use koinon_commons::devices::Device;
use serde::{Deserialize, Serialize};

/// One job for a device. A station keeps one in its journal for each job it takes, and a
/// registration server keeps one for each job it sends; each makes its own records.
///
/// `PrintJob` describes the document. `ForApplication` and `UnderGrant` record the
/// requesting application and principal; `ScopeMember` identifies the caller's scope.
/// Legacy gateway jobs retain `Origin`, while a local test page needs no remote provenance.
///
/// The device and the job's id are set when the job is taken and never change.
#[derive(Component, Debug, Clone, Serialize, Deserialize)]
#[component(mint = "device_task.evpack")]
#[component(no_ffi)]
pub struct DeviceTask {
    pub device: Ref<Device>,
    /// The id its sender gave the job. One id names one job, however often the request is
    /// repeated, and across restarts: a repeat of a job sent prints nothing again. A failed
    /// attempt may be retried only when the journal establishes that retrying is safe; an
    /// uncertain CUPS outcome never authorizes another print. A request under the same id
    /// with another document, device, format or number of copies is refused. Only a print carries an
    /// id: a weigh changes nothing, and no node keeps a record of one.
    ///
    /// The job ID is scoped to its requesting principal and application. Renewing a grant
    /// does not change that identity: `UnderGrant.requester` remains the same principal.
    /// A registry forwards the ID of its own job record so independent callers cannot collide.
    /// Legacy gateway jobs retain their `Origin` as the sender identity.
    #[active_type(LWW)]
    pub job_id: String,
    /// What its sender called the job, by which a person recognises it in a list.
    #[active_type(LWW)]
    pub name: String,
    /// Who asked for the job, in the caller's own terms, such as a user of the caller's own
    /// system. Taken from the first request, passed on to the station with the job, and
    /// never checked: only the caller knows who asked.
    #[active_type(LWW)]
    pub asked_by: Option<String>,
    #[active_type(LWW)]
    pub state: TaskState,
    /// How the latest attempt failed, as one word in snake case. None unless the state is
    /// failed. A station writes `device_failed` when the device, or the system software in
    /// front of it, refused the job; `device_timeout` when it did not answer in time; and
    /// `interrupted` when the station broke the attempt off part way, as when it stopped, before
    /// the attempt's document went. Pylon 0.1.0 wrote these words of attempts that may
    /// have printed: `interrupted` of every attempt it found unfinished as it started,
    /// `device_timeout` when it stopped `lp` at its time limit, and `device_failed` whenever `lp`
    /// failed, which `lp` also does once CUPS has the document. Of its failures, only one whose
    /// `lp` never started printed nothing for certain.
    #[active_type(LWW)]
    pub failure_code: Option<String>,
    /// What the device, or the system software in front of it, said of the failure.
    #[active_type(LWW)]
    pub failure_message: Option<String>,
    /// When the latest attempt began.
    pub accepted: Timestamp,
    /// When the latest attempt ended.
    #[active_type(LWW)]
    pub finished: Option<Timestamp>,
    /// The job in CUPS that the latest attempt makes, which a station keeps to find out what
    /// became of an attempt whose outcome it did not record. None on a registration server,
    /// and on the records of a station that sent each document in one request, as Pylon 0.1.0
    /// did, which name no job CUPS could be asked about.
    #[active_type(LWW)]
    pub cups_job: Option<CupsJob>,
}

pub use koinon_commons::jobs::AttemptState as TaskState;
