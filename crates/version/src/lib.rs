#![forbid(unsafe_code)]

pub mod port;

pub use port::{
    ASSERTLEDGER_VERSION, PACKAGE_VERSION_INVALID_ERROR, VersionError, parse_package_version,
    read_package_version, read_package_version_from_path,
};
