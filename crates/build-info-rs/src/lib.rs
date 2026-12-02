#![forbid(unsafe_code)]

pub mod port;

pub use port::{
    ASSERTLEDGER_SOURCE_REVISION, SourceRevision, WorktreeState, is_valid_git_object_id,
    parse_source_revision, read_source_revision, validate_source_revision_value,
};
