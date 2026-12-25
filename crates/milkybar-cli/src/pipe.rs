use std::{panic, process};

const KILLED_BY_SIGPIPE: i32 = 141;

pub fn exit_quietly_when_closed() {
    let report = panic::take_hook();
    panic::set_hook(Box::new(move |info| {
        let message = info.payload().downcast_ref::<String>();
        if message.is_some_and(|m| is_closed_pipe(m)) {
            process::exit(KILLED_BY_SIGPIPE);
        }
        report(info);
    }));
}

fn is_closed_pipe(message: &str) -> bool {
    message.starts_with("failed printing to std") && message.contains("Broken pipe")
}
