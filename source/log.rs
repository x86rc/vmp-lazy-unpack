use std::io::Write;

pub fn console(message: &str) {
    println!("{}", message);
    let _ = std::io::stdout().flush();
}
