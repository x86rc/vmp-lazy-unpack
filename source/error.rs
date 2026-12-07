use std::fmt;

#[derive(Debug)]
pub struct Error(pub String);

pub type Result<T, E = Error> = std::result::Result<T, E>;

pub fn error(message: impl Into<String>) -> Error {
    return Error(message.into());
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        return write!(formatter, "{}", self.0);
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(source: std::io::Error) -> Self {
        return Error(source.to_string());
    }
}

impl From<serde_json::Error> for Error {
    fn from(source: serde_json::Error) -> Self {
        return Error(source.to_string());
    }
}

impl From<x86rc_emu::Error> for Error {
    fn from(source: x86rc_emu::Error) -> Self {
        return Error(source.to_string());
    }
}

impl From<object::read::Error> for Error {
    fn from(source: object::read::Error) -> Self {
        return Error(source.to_string());
    }
}
