use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum JournalOpKind {
    SelectivePost,
    SmartPull,
    Undo,
    RestoreBackup,
    RestoreProtected,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum JournalStepState {
    Pending,
    InProgress,
    Done,
    Compensated,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JournalStep {
    pub name: String,
    pub state: JournalStepState,
    pub detail: Option<String>,
}

/// Write-ahead Saga journal persisted atomically before every mutating operation.
/// Because local disk and remote Git cannot share an ACID transaction,
/// `committed_remote = true` marks the explicit point of no return.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OperationJournal {
    pub schema_version: u32,
    pub idempotency_key: String,
    pub op_kind: JournalOpKind,
    pub started_at_utc: String,
    pub backup_filename: Option<String>,
    pub pre_head_oid: Option<String>,
    pub candidate_commit_oid: Option<String>,
    pub committed_remote: bool,
    pub completed: bool,
    pub affected_paths: Vec<String>,
    pub steps: Vec<JournalStep>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryAction {
    None,
    ResumeFinishCleanup,
    RollbackLocalFromBackup,
}

impl OperationJournal {
    pub fn new(
        idempotency_key: impl Into<String>,
        op_kind: JournalOpKind,
        started_at_utc: impl Into<String>,
        step_names: &[&str],
    ) -> Self {
        Self {
            schema_version: 1,
            idempotency_key: idempotency_key.into(),
            op_kind,
            started_at_utc: started_at_utc.into(),
            backup_filename: None,
            pre_head_oid: None,
            candidate_commit_oid: None,
            committed_remote: false,
            completed: false,
            affected_paths: Vec::new(),
            steps: step_names
                .iter()
                .map(|n| JournalStep {
                    name: (*n).to_string(),
                    state: JournalStepState::Pending,
                    detail: None,
                })
                .collect(),
        }
    }

    pub fn mark_step(&mut self, name: &str, state: JournalStepState, detail: Option<String>) {
        if let Some(step) = self.steps.iter_mut().find(|s| s.name == name) {
            step.state = state;
            step.detail = detail;
        }
    }

    /// Deterministic crash recovery plan run on startup when an unfinished journal is detected.
    pub fn recovery_plan(&self) -> RecoveryAction {
        if self.completed {
            return RecoveryAction::None;
        }
        if self.committed_remote {
            // Remote push already succeeded: finalize local state/logs, never roll back!
            RecoveryAction::ResumeFinishCleanup
        } else if self.backup_filename.is_some() {
            // Remote was never updated: safely restore local files from backup snapshot.
            RecoveryAction::RollbackLocalFromBackup
        } else {
            RecoveryAction::ResumeFinishCleanup
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_respects_commit_point() {
        let mut j = OperationJournal::new("k1", JournalOpKind::SelectivePost, "2026-12-24T00:00:00Z", &["backup", "push"]);
        j.backup_filename = Some("b.zip".into());
        assert_eq!(j.recovery_plan(), RecoveryAction::RollbackLocalFromBackup);

        j.committed_remote = true;
        assert_eq!(j.recovery_plan(), RecoveryAction::ResumeFinishCleanup);

        j.completed = true;
        assert_eq!(j.recovery_plan(), RecoveryAction::None);
    }
}
