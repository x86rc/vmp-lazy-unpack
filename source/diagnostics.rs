use std::fs::File;
use std::io::Write;
use std::path::Path;

use serde::Serialize;

use crate::error::Result;
use crate::report::Event;

pub struct Diagnostics {
    events: File,
}

#[derive(Serialize)]
struct Row<'a> {
    kind: &'static str,
    event: &'a Event,
}

impl Diagnostics {
    pub fn create(directory: &Path) -> Result<Diagnostics> {
        return Ok(Diagnostics {
            events: File::create(directory.join("events.jsonl"))?,
        });
    }

    pub fn record(&self, event: &Event) -> Result<()> {
        let mut line = serde_json::to_string(&Row {
            kind: "event",
            event,
        })?;
        line.push('\n');
        (&self.events).write_all(line.as_bytes())?;
        return Ok(());
    }
}
