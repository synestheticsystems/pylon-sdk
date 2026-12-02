//! Where a print job stands, as a station reports it.

use serde::{Deserialize, Serialize};

use crate::{EnvelopeRefused, InEnvelope, TaskState};

/// Where a job stands in the station's journal: the answer to
/// [`crate::RequestToStation::Print`], and to every print under version 2 and on the direct path,
/// which a registry passes on to the caller that sent the job. Under version 2 and on the direct
/// path it is the Commons' `JobAttempt`, with its `JobFailure` when the attempt failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobReport {
    /// By the name the store keeps a state under; [`TaskState`] says what each means.
    pub state: TaskState,
    /// How the latest attempt failed. None unless the state is failed.
    pub failure: Option<JobFailure>,
    /// When the latest attempt began, in milliseconds since the Unix epoch.
    pub accepted_ms: i64,
    /// When the latest attempt ended, in milliseconds since the Unix epoch. None while the
    /// attempt has no outcome.
    pub finished_ms: Option<i64>,
}

/// A job's report, read from the bytes of its frame.
impl InEnvelope for JobReport {
    fn envelope_with_id(&self, id: ankurah_commons::property::Ulid) -> Result<Vec<u8>, EnvelopeRefused> {
        use ankurah_commons::property::Timestamp;
        use koinon_commons::jobs::{JobAttempt, JobFailure as Failure};
        crate::connection::envelope::answer(
            id,
            (
                JobAttempt {
                    state: self.state,
                    accepted: Timestamp::from_unix_millis(self.accepted_ms),
                    finished: self.finished_ms.map(Timestamp::from_unix_millis),
                },
                self.failure.as_ref().map(|f| Failure { code: f.code.clone(), message: f.message.clone() }),
            ),
        )
    }
    fn read(received: &[u8]) -> Result<Self, EnvelopeRefused> {
        use koinon_commons::jobs::{JobAttempt, JobFailure as Failure};
        let (attempt, failure): (JobAttempt, Option<Failure>) = crate::connection::envelope::read_answer(received)?;
        if (attempt.state == TaskState::Failed) != failure.is_some() || (attempt.state == TaskState::Accepted) != attempt.finished.is_none()
        {
            return Err(crate::connection::envelope::malformed("inconsistent job attempt"));
        }
        Ok(Self {
            state: attempt.state,
            accepted_ms: attempt.accepted.unix_millis(),
            finished_ms: attempt.finished.map(|t| t.unix_millis()),
            failure: failure.map(|f| JobFailure { code: f.code, message: f.message }),
        })
    }
}

/// How a job's latest attempt failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobFailure {
    /// One word in snake case, as the station's journal records it in a `DeviceTask`'s
    /// `failure_code`: `device_failed`, `device_timeout` or `interrupted`.
    pub code: String,
    /// What the device, or the system software in front of it, said of the failure.
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_report_of_a_sent_job_has_this_json_shape() {
        let sent =
            JobReport { state: TaskState::Sent, failure: None, accepted_ms: 1_794_600_000_000, finished_ms: Some(1_794_600_000_250) };
        assert_eq!(
            serde_json::to_value(&sent).unwrap(),
            json!({ "state": "sent", "failure": null, "accepted_ms": 1_794_600_000_000i64, "finished_ms": 1_794_600_000_250i64 })
        );
    }

    #[test]
    fn a_report_of_a_failed_job_carries_its_failure() {
        let failed = JobReport {
            state: TaskState::Failed,
            failure: Some(JobFailure { code: "device_failed".into(), message: "out of labels".into() }),
            accepted_ms: 1_794_600_000_000,
            finished_ms: Some(1_794_600_001_000),
        };
        let value = serde_json::to_value(&failed).unwrap();
        assert_eq!(
            value,
            json!({
                "state": "failed",
                "failure": { "code": "device_failed", "message": "out of labels" },
                "accepted_ms": 1_794_600_000_000i64,
                "finished_ms": 1_794_600_001_000i64,
            })
        );
        assert_eq!(serde_json::from_value::<JobReport>(value).unwrap(), failed);
    }

    #[test]
    fn every_state_travels_as_the_name_the_model_stores_it_under() {
        for (state, name) in [(TaskState::Accepted, "accepted"), (TaskState::Sent, "sent"), (TaskState::Failed, "failed")] {
            let report = JobReport { state, failure: None, accepted_ms: 0, finished_ms: None };
            let value = serde_json::to_value(&report).unwrap();
            assert_eq!(value["state"], json!(name));
            assert_eq!(serde_json::from_value::<JobReport>(value).unwrap(), report);
        }
    }

    #[test]
    fn a_state_the_model_does_not_name_does_not_read() {
        let report = json!({ "state": "printed", "failure": null, "accepted_ms": 0, "finished_ms": null });
        assert!(serde_json::from_value::<JobReport>(report).is_err());
    }
}
