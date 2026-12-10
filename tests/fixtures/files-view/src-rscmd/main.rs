use std::net::{TcpListener, TcpStream};
use std::process::Command;

// benign fixture: the shell name comes from a named program function
#[inline(never)]
fn qa_shell_name() -> &'static str { "cmd.exe" }

#[inline(never)]
fn qa_run(args: usize) {
    if args > 5 {
        let _l = TcpListener::bind("127.0.0.1:0");
        let _c = TcpStream::connect("127.0.0.1:9");
        let _ = Command::new(qa_shell_name()).arg("/c").arg("echo qa").status();
    }
}

fn main() { qa_run(std::env::args().count()); }
