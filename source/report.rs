use std::fmt::{self, Write};

use serde::{Serialize, Serializer};
use serde_json::{Map, Value};

pub type Object = Map<String, Value>;

pub fn to_object(value: impl Serialize) -> Object {
    let Ok(Value::Object(object)) = serde_json::to_value(value) else {
        return Object::new();
    };
    return object;
}

pub struct Hex(pub u64);

impl fmt::Display for Hex {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        return write!(formatter, "{:#x}", self.0);
    }
}

impl Serialize for Hex {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        return serializer.collect_str(self);
    }
}

pub fn hex(value: u64) -> Value {
    return Value::from(Hex(value).to_string());
}

pub fn bytes_value(data: &[u8]) -> Value {
    let mut text = String::with_capacity(data.len() * 2);
    for byte in data {
        let _ = write!(text, "{:02x}", byte);
    }
    return Value::String(text);
}

#[derive(Clone, Debug)]
pub struct ModuleImage {
    pub name: String,
    pub base: u64,
    pub size: u32,
    pub entry: u64,
    pub path: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    UnhandledInterrupt,
    SingleStepUnsupported,
    SingleStepDispatch,
    SingleStepReturn,
    SingleStepUnwind,
    LzmaFallback,
    LzmaAccelerated,
    DiscoveredCrcAccelerated,
    DiscoveredCrcError,
    ImportStubError,
    GuestHardError,
    UnknownImport,
    ImportStub,
    ModuleExit,
    Cpuid,
    Syscall,
    PebMemoryRead,
    EmulationReachedUnpackedEntry,
    UnrestoredCodeEntry,
    InvalidMemory,
    UnsupportedSyscallMode,
}

impl EventKind {
    pub fn name(&self) -> String {
        return match serde_json::to_value(self) {
            Ok(Value::String(name)) => name,
            _ => String::new(),
        };
    }
}

#[derive(Serialize)]
pub struct Event {
    pub kind: EventKind,
    pub address: u64,
    pub instruction_count: u64,
    pub details: Object,
}
