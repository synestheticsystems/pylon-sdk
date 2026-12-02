use std::fmt;

use ankurah::{property::PropertyError, value::Value, Property};
use serde::{Deserialize, Serialize};

/// The job in CUPS that a station's latest attempt at a print makes, by which the station finds
/// that job again. When CUPS's answer is lost, or the station stops before it records how the
/// attempt went, the station asks CUPS about this job alone.
///
/// The station records where the job goes, its scheduler and its queue, as the attempt begins and
/// before anything reaches CUPS; and adds which job CUPS made, its number and its own `job-uuid`,
/// once CUPS has made the job and shown it carrying the station's mark, and before the station
/// sends the document, so that an attempt without it sent no document. The station's mark is the
/// id of the task's entity, which the station writes at the end of the name of every job it asks
/// CUPS to make for the task, its `job-name`, so that it can find a job whose number it never
/// learned, as when CUPS's answer to Create-Job is lost. Stored as JSON, as `{"scheduler":
/// "/private/var/run/cupsd", "queue": "Zebra_GK420d", "identity": {"id": 12, "uuid":
/// "urn:uuid:…"}}`. A value of another shape, or one that names no job CUPS could have, is refused
/// on writing as on reading, rather than read as an attempt that sent nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CupsJob {
    /// Where the station reached CUPS, as it names its scheduler: the path of the scheduler's
    /// domain socket, which in a test is a stand-in's. CUPS numbers its jobs per scheduler.
    pub scheduler: String,
    /// The queue the job prints on.
    pub queue: String,
    /// Which job CUPS made; none until CUPS has made it and shown it carrying the station's mark.
    pub identity: Option<CupsJobIdentity>,
}

/// Which job CUPS made for an attempt: the number CUPS gave it, by which every request names it,
/// and the `job-uuid` CUPS gave it, which no other job of CUPS's has. CUPS gives a number again
/// once its spool is cleared, or restored from an earlier copy, so a job under the number is the
/// attempt's only while it carries the attempt's `job-uuid`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CupsJobIdentity {
    /// The job's `job-id`, from 1.
    pub id: i32,
    /// The job's `job-uuid`, such as `urn:uuid:` and a UUID, which the station reads back as CUPS
    /// makes the job, since CUPS's answer to Create-Job does not give it.
    pub uuid: String,
}

/// Why a value is no `CupsJob`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotCupsJob {
    /// It names no scheduler, or no queue.
    Unplaced,
    /// It gives CUPS's job a number below 1, which CUPS never gives.
    Unnumbered(i32),
    /// It names CUPS's job without its `job-uuid`.
    WithoutUuid(i32),
}

impl fmt::Display for NotCupsJob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NotCupsJob::Unplaced => write!(f, "a CUPS job names its scheduler and its queue"),
            NotCupsJob::Unnumbered(id) => write!(f, "CUPS numbers its jobs from 1, not {id}"),
            NotCupsJob::WithoutUuid(id) => write!(f, "CUPS's job {id} is named without its job-uuid"),
        }
    }
}

impl std::error::Error for NotCupsJob {}

impl CupsJob {
    fn check(&self) -> Result<(), NotCupsJob> {
        if self.scheduler.is_empty() || self.queue.is_empty() {
            return Err(NotCupsJob::Unplaced);
        }
        match &self.identity {
            Some(CupsJobIdentity { id, .. }) if *id < 1 => Err(NotCupsJob::Unnumbered(*id)),
            Some(CupsJobIdentity { id, uuid }) if uuid.is_empty() => Err(NotCupsJob::WithoutUuid(*id)),
            _ => Ok(()),
        }
    }
}

/// `refused` as the property error of a value that is no `CupsJob`.
fn invalid(refused: NotCupsJob) -> PropertyError {
    PropertyError::InvalidValue { value: refused.to_string(), ty: "CupsJob".to_owned() }
}

impl Property for CupsJob {
    const VALUE_TYPE: &'static str = "json";

    fn into_value(&self) -> Result<Option<Value>, PropertyError> {
        self.check().map_err(invalid)?;
        Value::json(self).map(Some).map_err(|error| PropertyError::SerializeError(Box::new(error)))
    }

    fn from_value(value: Option<Value>) -> Result<Self, PropertyError> {
        match value {
            Some(json @ Value::Json(_)) => {
                let job: CupsJob = json.parse_as_json().map_err(|error| PropertyError::DeserializeError(Box::new(error)))?;
                job.check().map_err(invalid)?;
                Ok(job)
            }
            Some(other) => Err(PropertyError::InvalidVariant { given: other, ty: "CupsJob".to_owned() }),
            None => Err(PropertyError::Missing),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const UUID: &str = "urn:uuid:5b1d2c3a-0f4e-4d2c-8b1a-0e9f8d7c6b5a";

    fn job(identity: Option<(i32, &str)>) -> CupsJob {
        CupsJob {
            scheduler: "/private/var/run/cupsd".to_owned(),
            queue: "Zebra_GK420d".to_owned(),
            identity: identity.map(|(id, uuid)| CupsJobIdentity { id, uuid: uuid.to_owned() }),
        }
    }

    #[test]
    fn a_job_is_stored_as_json_and_read_back_with_or_without_which_job_cups_made() {
        let stored = job(Some((12, UUID))).into_value().unwrap().unwrap();
        let shape = json!({ "scheduler": "/private/var/run/cupsd", "queue": "Zebra_GK420d", "identity": { "id": 12, "uuid": UUID } });
        assert_eq!(stored, Value::Json(shape));
        for held in [job(Some((12, UUID))), job(None)] {
            assert_eq!(CupsJob::from_value(held.into_value().unwrap()).unwrap(), held);
        }
    }

    // A value of another shape, such as one that names CUPS's job by its number alone, would
    // otherwise read as an attempt that never had a job, and so sent no document.
    #[test]
    fn a_job_without_its_place_numbered_below_1_named_without_its_uuid_or_of_another_shape_is_refused() {
        let invalid = [
            json!({ "scheduler": "", "queue": "Zebra_GK420d", "identity": null }),
            json!({ "scheduler": "/private/var/run/cupsd", "queue": "", "identity": null }),
            json!({ "scheduler": "/private/var/run/cupsd", "queue": "Zebra_GK420d", "identity": { "id": 0, "uuid": UUID } }),
            json!({ "scheduler": "/private/var/run/cupsd", "queue": "Zebra_GK420d", "identity": { "id": 12, "uuid": "" } }),
        ];
        for value in invalid {
            let read = CupsJob::from_value(Some(Value::Json(value.clone())));
            assert!(matches!(read, Err(PropertyError::InvalidValue { .. })), "{value}: {read:?}");
        }
        let numbered_alone = json!({ "scheduler": "/private/var/run/cupsd", "queue": "Zebra_GK420d", "identity": { "id": 12 } });
        let flat = json!({ "scheduler": "/private/var/run/cupsd", "queue": "Zebra_GK420d", "uuid": UUID, "id": 12 });
        for value in [numbered_alone, flat] {
            let read = CupsJob::from_value(Some(Value::Json(value.clone())));
            assert!(matches!(read, Err(PropertyError::DeserializeError(_))), "{value}: {read:?}");
        }
        assert!(matches!(CupsJob::from_value(None), Err(PropertyError::Missing)));
    }

    // The station records the job before it sends the document, so a job it could not read back
    // is never written: the write fails, and no document goes.
    #[test]
    fn a_job_that_would_not_read_back_is_refused_as_it_is_written() {
        for refused in [job(Some((12, ""))), job(Some((0, UUID)))] {
            assert!(matches!(refused.into_value(), Err(PropertyError::InvalidValue { .. })), "{refused:?}");
        }
    }
}
