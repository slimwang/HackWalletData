use std::process::ExitCode;

fn main() -> ExitCode {
    let cancel = hwd_core::CancelToken::default();
    let handler = cancel.clone();
    let _ = ctrlc::set_handler(move || {
        if handler.is_canceled() {
            std::process::exit(130);
        }
        handler.cancel();
    });
    hwd_cli::run(std::env::args_os(), &cancel)
}
