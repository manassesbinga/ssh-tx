#[cfg(unix)]
mod unix_bridge {
    use ssh_tx::protocol::{
        read_framed_line, write_framed_line, ErrorCode, Response, TxState, BRIDGE_REPLY_TIMEOUT_MS,
        MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, SOCKET_IO_TIMEOUT_MS, SOCKET_PATH,
    };
    use std::env;
    use std::io::{self, Write};
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    fn emit_error(code: ErrorCode, msg: &str) -> i32 {
        let resp = Response::err(None, None, TxState::Idle, false, code, msg);
        let mut out = io::stdout();
        let _ = write_framed_line(&mut out, &resp.to_json_line(), MAX_RESPONSE_BYTES);
        1
    }

    pub fn run() -> i32 {
        if let Ok(orig) = env::var("SSH_ORIGINAL_COMMAND") {
            if !orig.trim().is_empty() {
                return emit_error(
                    ErrorCode::OriginalCommandForbidden,
                    "SSH_ORIGINAL_COMMAND must be empty.",
                );
            }
        }

        let line = match read_framed_line(io::stdin(), MAX_REQUEST_BYTES) {
            Ok(l) => l,
            Err(code) => {
                return emit_error(code, "invalid request frame on bridge stdin.");
            }
        };

        let sock_path = {
            #[cfg(feature = "fault-injection")]
            {
                env::var("SSH_TX_SOCKET_PATH").unwrap_or_else(|_| SOCKET_PATH.to_string())
            }
            #[cfg(not(feature = "fault-injection"))]
            {
                SOCKET_PATH.to_string()
            }
        };
        let mut stream = match UnixStream::connect(&sock_path) {
            Ok(s) => s,
            Err(e) => {
                return emit_error(
                    ErrorCode::HealthcheckFailed,
                    &format!("failed to connect to guardian socket: {e}"),
                );
            }
        };

        let io_timeout = Some(Duration::from_millis(SOCKET_IO_TIMEOUT_MS));
        let _ = stream.set_read_timeout(io_timeout);
        let _ = stream.set_write_timeout(io_timeout);

        if write_framed_line(&mut stream, &line, MAX_REQUEST_BYTES).is_err() {
            return emit_error(
                ErrorCode::ProtocolInvalid,
                "failed to forward request to guardian.",
            );
        }
        let _ = stream.shutdown(Shutdown::Write);
        let _ = stream.set_read_timeout(Some(Duration::from_millis(BRIDGE_REPLY_TIMEOUT_MS)));

        let reply = match read_framed_line(&mut stream, MAX_RESPONSE_BYTES) {
            Ok(r) => r,
            Err(code) => {
                return emit_error(code, "invalid response from guardian.");
            }
        };

        let mut out = io::stdout();
        if out.write_all(reply.as_bytes()).is_err()
            || out.write_all(b"\n").is_err()
            || out.flush().is_err()
        {
            return 1;
        }
        0
    }
}

fn main() {
    #[cfg(unix)]
    std::process::exit(unix_bridge::run());

    #[cfg(not(unix))]
    {
        eprintln!("ssh-tx-bridge only runs on Linux/Unix.");
        std::process::exit(1);
    }
}
