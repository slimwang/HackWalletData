use std::io::Write;

use log::{Level, Log, Metadata, Record};

struct Stderr;

static LOGGER: Stderr = Stderr;

pub(crate) fn init() {
    let _ = log::set_logger(&LOGGER);
}

impl Log for Stderr {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.level() <= log::max_level()
    }

    fn log(&self, record: &Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let label = label(record.level());
        let message = record.args().to_string();
        let message = message.trim_end_matches('\n').replace('\n', "\n      ");
        let mut stderr = std::io::stderr().lock();
        let _ = if record.level() >= Level::Debug {
            let file = record.file().map_or("???", basename);
            writeln!(
                stderr,
                "{label} {file}:{}: {message}",
                record.line().unwrap_or(0)
            )
        } else {
            writeln!(stderr, "{label} {message}")
        };
    }

    fn flush(&self) {
        let _ = std::io::stderr().flush();
    }
}

fn label(level: Level) -> &'static str {
    match level {
        Level::Error => "[ERR]",
        Level::Warn => "[WRN]",
        Level::Info => "[INF]",
        Level::Debug | Level::Trace => "[DBG]",
    }
}

fn basename(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}
