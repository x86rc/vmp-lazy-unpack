use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use vmp_unpack::arch::{Arch, BIT32, BIT64};
use vmp_unpack::error::{error, Result};
use vmp_unpack::run::{project_root, run, Options};

struct Arguments {
    input: PathBuf,
    output: Option<String>,
    arch: &'static Arch,
    verbose: bool,
    single_step: bool,
    imports_only: bool,
}

fn parse_arguments() -> std::result::Result<Arguments, String> {
    let mut positionals = Vec::new();
    let mut unknown = Vec::new();
    let (mut arch, mut verbose, mut single_step, mut imports_only) = (&BIT64, false, false, false);
    for argument in std::env::args().skip(1) {
        match argument.as_str() {
            "--32bit" => arch = &BIT32,
            "--verbose" => verbose = true,
            "--single_step" => single_step = true,
            "--imports_only" | "--only_imports" => imports_only = true,
            flag if flag.starts_with('-') && flag.len() > 1 => unknown.push(argument),
            _ if positionals.len() < 2 => positionals.push(argument),
            _ => unknown.push(argument),
        }
    }
    if positionals.is_empty() {
        return Err("missing input path".to_string());
    }
    if !unknown.is_empty() {
        return Err(format!("unrecognized arguments {}", unknown.join(" ")));
    }
    return Ok(Arguments {
        input: PathBuf::from(&positionals[0]),
        output: positionals.get(1).cloned(),
        arch,
        verbose,
        single_step,
        imports_only,
    });
}

fn output_path(arguments: &Arguments, input: &Path, directory: &Path) -> Result<PathBuf> {
    let suffix = input.extension().map_or(".bin".to_string(), |extension| {
        format!(".{}", extension.to_string_lossy())
    });
    let stem = input
        .file_stem()
        .map(|stem| stem.to_string_lossy().to_string())
        .unwrap_or_default();
    let tag = if arguments.imports_only {
        "imports"
    } else {
        "unpacked"
    };
    let default_name = format!("{}_{}{}", stem, tag, suffix);
    let Some(requested) = &arguments.output else {
        return Ok(std::path::absolute(directory)?.join(default_name));
    };
    let path = Path::new(requested);
    if path.is_dir() || requested.ends_with(['/', '\\']) {
        return Ok(std::path::absolute(path)?.join(default_name));
    }

    let mut name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .ok_or_else(|| error("output has no filename"))?;
    if name.ends_with([' ', '.']) || name.contains(['<', '>', ':', '"', '|', '?', '*', '\0']) {
        return Err(error("invalid output filename"));
    }
    let base = name.split('.').next().unwrap_or_default().to_uppercase();
    let reserved = ["CON", "PRN", "AUX", "NUL"].contains(&base.as_str())
        || (base.len() == 4
            && (base.starts_with("COM") || base.starts_with("LPT"))
            && matches!(base.as_bytes()[3], b'1'..=b'9'));
    if reserved {
        return Err(error("reserved windows output filename"));
    }
    if Path::new(&name).extension().is_none() {
        name.push_str(&suffix);
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(directory);
    Ok(std::path::absolute(parent)?.join(name))
}

fn trace_directory() -> Result<PathBuf> {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let directory = std::env::current_dir()?
        .join("scratch")
        .join(format!("trace_{}", millis));
    std::fs::create_dir_all(&directory)?;
    return Ok(directory);
}

fn execute(arguments: &Arguments) -> Result<()> {
    let input = std::path::absolute(&arguments.input)?;
    std::fs::metadata(&input)?;
    let root = project_root();
    let default_output_dir = std::env::current_dir()?.join("output");
    let output = output_path(arguments, &input, &default_output_dir)?;
    let trace = (arguments.verbose && !arguments.imports_only)
        .then(trace_directory)
        .transpose()?;
    return run(&Options {
        input: &input,
        output: &output,
        trace: trace.as_deref(),
        project_root: &root,
        arch: arguments.arch,
        single_step: arguments.single_step,
        imports_only: arguments.imports_only,
    });
}

fn main() -> ExitCode {
    let arguments = match parse_arguments() {
        Ok(arguments) => arguments,
        Err(message) => {
            eprintln!("{}", message);
            return ExitCode::from(2);
        }
    };
    if let Err(failure) = execute(&arguments) {
        eprintln!("{}", failure.0);
        return ExitCode::from(1);
    }
    return ExitCode::SUCCESS;
}
