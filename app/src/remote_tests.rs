//! A fake `ssh` stands in for the other machine: a shell script that reads the options the app
//! gives, runs the remote command here and forwards sockets as a running ssh does.

use std::{
    os::unix::{
        fs::PermissionsExt as _,
        net::{UnixListener, UnixStream},
    },
    process, thread,
};

use kage_rpc::{
    PROTOCOL,
    v0::{
        HelloReq, HelloResp, ShutdownReq, ShutdownResp,
        bootstrap_server::{Bootstrap, BootstrapServer},
    },
};
use serde_json::json;
use tokio::{sync::mpsc, task::JoinHandle, time::sleep};
use tonic::{Request, Response, Status, codegen::tokio_stream::wrappers::UnixListenerStream};

use super::*;
use crate::desktop::{
    connection::{self, ConnectError, Connection, ConnectionState, Update},
    daemon::{self, Started},
    live,
    project::Fixture,
    transfer,
};

/// After lines that set `D`, the directory of the [`Machine`], and `EXE`, this test program.
/// `$D/down` holds what ssh says when it cannot log in, `$D/no-shell` makes the login one that
/// runs no commands.
const FAKE_SSH: &str = r#"
printf '%s\n' "$@" > "$D/calls/$$"
master= sock= op= sides=
while [ $# -gt 0 ]; do
  case "$1" in
    --) shift; break ;;
    -M) master=1; shift ;;
    -S) sock=$2; shift 2 ;;
    -O) op=$2; shift 2 ;;
    -L) sides=$2; shift 2 ;;
    -o|-F) shift 2 ;;
    -*) shift ;;
    *) break ;;
  esac
done
shift
if [ -n "$op" ]; then
  if [ ! -S "$sock" ]; then
    echo "Control socket connect($sock): No such file or directory" >&2
    exit 255
  fi
  echo "$op $sides" > "$D/request.new"
  mv "$D/request.new" "$D/request"
  i=0
  while [ ! -e "$D/reply" ] && [ $i -lt 200 ]; do sleep 0.02; i=$((i+1)); done
  reply=$(cat "$D/reply")
  rm -f "$D/reply"
  [ "$reply" = ok ] && exit 0
  echo "$reply" >&2
  exit 255
fi
if [ -e "$D/down" ]; then
  cat "$D/down" >&2
  exit 255
fi
HOME="$D/home"
export HOME
if [ -n "$master" ]; then
  echo $$ > "$D/master"
  KAGE_FAKE_SSH="$D" KAGE_FAKE_CONTROL="$sock" KAGE_FAKE_COMMAND="$1"
  export KAGE_FAKE_SSH KAGE_FAKE_CONTROL KAGE_FAKE_COMMAND
  exec "$EXE" --ignored --exact desktop::remote::tests::fake_ssh_master --nocapture
fi
echo "Welcome to box"
[ -e "$D/no-shell" ] && exit 1
# Not exec: the command there outlives an ssh that is killed here.
/bin/sh -c "$1"
"#;

/// The running ssh of [`FAKE_SSH`], not a test: what it forwards ends with this process.
#[test]
#[ignore = "run by the fake ssh of the other tests"]
fn fake_ssh_master() {
    let Some(dir) = std::env::var_os("KAGE_FAKE_SSH").map(PathBuf::from) else {
        return;
    };
    let _control = UnixListener::bind(std::env::var_os("KAGE_FAKE_CONTROL").unwrap()).unwrap();
    let mut command = process::Command::new("/bin/sh")
        .arg("-c")
        .arg(std::env::var_os("KAGE_FAKE_COMMAND").unwrap())
        .spawn()
        .unwrap();
    fs::write(dir.join("command"), command.id().to_string()).unwrap();
    loop {
        if let Ok(request) = fs::read_to_string(dir.join("request")) {
            fs::remove_file(dir.join("request")).unwrap();
            let (op, sides) = request.trim_end().split_once(' ').unwrap();
            let (here, there) = sides.split_once(':').unwrap();
            let reply = match op {
                "forward" => match UnixListener::bind(here) {
                    Ok(listener) => {
                        let (there, dir) = (there.to_owned(), dir.clone());
                        thread::spawn(move || forward(&listener, &there, &dir));
                        "ok".to_owned()
                    }
                    Err(e) => format!("mux_client_forward: forwarding request failed: {e}"),
                },
                _ => "ok".to_owned(),
            };
            fs::write(dir.join("reply.new"), reply).unwrap();
            fs::rename(dir.join("reply.new"), dir.join("reply")).unwrap();
        }
        if let Some(status) = command.try_wait().unwrap() {
            process::exit(status.code().unwrap_or(255));
        }
        thread::sleep(Duration::from_millis(10));
    }
}

/// Connects what `listener` accepts to the socket `there`.
fn forward(listener: &UnixListener, there: &str, dir: &Path) {
    for near in listener.incoming() {
        let near = near.unwrap();
        if dir.join("no-forward").exists() {
            eprintln!("channel 2: open failed: administratively prohibited: open failed");
            continue;
        }
        let far = match UnixStream::connect(there) {
            Ok(far) => far,
            Err(e) => {
                eprintln!("channel 2: open failed: connect failed: {e}");
                continue;
            }
        };
        let ways = [
            (near.try_clone().unwrap(), far.try_clone().unwrap()),
            (far, near),
        ];
        for (mut from, mut to) in ways {
            thread::spawn(move || {
                let _ = io::copy(&mut from, &mut to);
                let _ = to.shutdown(std::net::Shutdown::Write);
            });
        }
    }
}

/// The daemon of a project, as far as a connection asks for it.
struct Daemon {
    data: PathBuf,
    protocol: u32,
}

#[tonic::async_trait]
impl Bootstrap for Daemon {
    async fn hello(&self, _: Request<HelloReq>) -> Result<Response<HelloResp>, Status> {
        Ok(Response::new(HelloResp {
            version: env!("CARGO_PKG_VERSION").into(),
            protocol: self.protocol,
            pid: 7,
            mode: "managed".into(),
            data_dir: self.data.to_string_lossy().into_owned(),
            ..Default::default()
        }))
    }

    async fn shutdown(&self, _: Request<ShutdownReq>) -> Result<Response<ShutdownResp>, Status> {
        Err(Status::unimplemented("not used"))
    }
}

/// The machine `box`: a directory with the fake `ssh` that reaches it, its home and a project.
struct Machine {
    dir: Fixture,
    env: Arc<Env>,
    ssh: Arc<Ssh>,
}

impl Machine {
    fn new(label: &str) -> Self {
        // A socket path has at most 104 bytes.
        let dir = Fixture::new_in(Path::new("/tmp"), &format!("box-{label}"));
        for sub in ["home", "calls", "my work/acme/kage-data"] {
            fs::create_dir_all(dir.0.join(sub)).unwrap();
        }
        let exe = std::env::current_exe().unwrap();
        let script = format!(
            "#!/bin/sh\nD={}\nEXE={}\n{FAKE_SSH}",
            quote(&dir.0.to_string_lossy()),
            quote(&exe.to_string_lossy())
        );
        write_program(&dir.0.join("ssh"), &script);
        let env = Arc::new(Env::at(&dir.0));
        let ssh = Arc::new(Ssh::new(env.clone(), "box", "~/kage").unwrap());
        Self { dir, env, ssh }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.0.join(name)
    }

    fn data(&self) -> PathBuf {
        self.path("my work/acme/kage-data")
    }

    fn site(&self, data: PathBuf) -> Site {
        Site::remote(&self.env, Via::Ssh(self.ssh.clone()), data)
    }

    /// Installs a `kage` there: a script whose arguments are in `$*`.
    fn install(&self, script: &str) {
        let script = format!(
            "#!/bin/sh\nD={}\n{script}",
            quote(&self.dir.0.to_string_lossy())
        );
        write_program(&self.path("home/kage"), &script);
    }

    /// Runs a daemon of `protocol` for the project, which `kage project serve` finds.
    fn run_daemon(&self, protocol: u32) {
        let socket = self.path("d.sock");
        let served = Served {
            name: "acme".into(),
            data: self.data(),
            socket: socket.clone(),
            pid: 7,
            version: env!("CARGO_PKG_VERSION").into(),
            protocol,
            proxy: "http://127.0.0.1:1".into(),
        };
        fs::write(self.path("served"), json!(served).to_string()).unwrap();
        self.install(
            r#"case "$*" in "--json project serve"*) cat "$D/served" ;; *) exit 2 ;; esac"#,
        );
        let listener = tokio::net::UnixListener::bind(socket).unwrap();
        let service = BootstrapServer::new(Daemon {
            data: self.data(),
            protocol,
        });
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(service)
                .serve_with_incoming(UnixListenerStream::new(listener)),
        );
    }

    /// Opens the project as the launcher does.
    async fn start(&self) -> Started {
        let site = self.site(self.path("my work/acme"));
        daemon::start(&self.env, site, None, /* create= */ false)
            .await
            .expect("start")
    }

    /// The pids of the running ssh and of its command on the other side.
    fn pids(&self) -> [i32; 2] {
        ["master", "command"].map(|name| {
            let pid = fs::read_to_string(self.path(name)).unwrap();
            pid.trim().parse().unwrap()
        })
    }

    /// Waits until no process or socket of the connection `pids` is left.
    async fn nothing_left(&self, pids: [i32; 2]) {
        eventually("the ssh processes end", || pids.into_iter().all(gone)).await;
        assert_eq!(names(&self.path("s")), [""; 0], "no socket is left");
    }

    /// The arguments of every ssh that ran.
    fn calls(&self) -> Vec<Vec<String>> {
        fs::read_dir(self.path("calls"))
            .unwrap()
            .map(|e| {
                let text = fs::read_to_string(e.unwrap().path()).unwrap();
                text.lines().map(str::to_owned).collect()
            })
            .collect()
    }
}

/// What the app shows of a connection that [`connection::monitor`] keeps.
struct App {
    shown: Connection,
    updates: mpsc::Receiver<Update>,
    monitor: JoinHandle<()>,
}

impl App {
    fn connect(started: Started) -> Self {
        let (tx, updates) = mpsc::channel(8);
        let mut shown = Connection::default();
        shown.select(started.site.clone());
        let Started { site, tunnel } = started;
        let hold = Arc::default();
        let monitor = connection::monitor(site, tunnel, hold, shown.generation, tx);
        Self {
            shown,
            updates,
            monitor: tokio::spawn(monitor),
        }
    }

    async fn until(&mut self, done: impl Fn(&Connection) -> bool) {
        let wait = async {
            while !done(&self.shown) {
                let update = self.updates.recv().await;
                self.shown.accept(update.expect("the monitor runs"));
            }
        };
        let in_time = timeout(Duration::from_secs(30), wait).await.is_ok();
        let (state, problem) = (&self.shown.state, &self.shown.problem);
        assert!(in_time, "still {state:?}: {problem:?}");
    }

    async fn connected(&mut self) {
        self.until(|c| c.state == ConnectionState::Connected).await;
    }
}

fn write_program(path: &Path, text: &str) {
    fs::write(path, text).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn names(dir: &Path) -> Vec<String> {
    fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect()
}

fn gone(pid: i32) -> bool {
    kill(Pid::from_raw(pid), None).is_err()
}

async fn eventually(what: &str, done: impl Fn() -> bool) {
    let wait = async {
        while !done() {
            sleep(Duration::from_millis(5)).await;
        }
    };
    assert!(
        timeout(Duration::from_secs(10), wait).await.is_ok(),
        "{what}"
    );
}

/// The host key check stays as the user has it, and the host is never read as an option.
fn check_arguments(args: &[String]) {
    for arg in args {
        let arg = arg.to_ascii_lowercase();
        assert!(
            !arg.contains("stricthostkeychecking") && !arg.contains("userknownhostsfile"),
            "{args:?}"
        );
    }
    let end = args
        .iter()
        .position(|a| a == "--")
        .expect("an end of options");
    assert_eq!(args[end + 1], "box", "{args:?}");
}

#[test]
fn every_login_shell_passes_arguments_on_unchanged() {
    const PRINT: &str = r#"for a in "$@"; do printf '%s\0' "$a"; done"#;
    let args = [
        "a b",
        "",
        "it's",
        "''",
        r#"say "hi""#,
        "$(touch ran)",
        "`touch ran`",
        "$HOME ${HOME}",
        "\\",
        r"a\'b\\c\n",
        "ends with \\",
        "two\nlines\n",
        "-n",
        "--",
        "*",
        "~/x",
        "a;b & c | d > e < f",
        "{a,b} (c) [d]",
        "!! #no %s ^x",
        "é ü 漢字 🦀",
    ];
    let want: Vec<u8> = args
        .iter()
        .flat_map(|a| [a.as_bytes(), b"\0"].concat())
        .collect();
    let home = Fixture::new("remote-shells");
    for shell in ["/bin/sh", "fish", "zsh", "bash", "dash"] {
        let ran = process::Command::new(shell)
            .arg("-c")
            .arg(remote_command(PRINT, &args))
            .current_dir(&home.0)
            .env("HOME", &home.0)
            .env("XDG_CONFIG_HOME", home.0.join("config"))
            .env("XDG_DATA_HOME", home.0.join("data"))
            .env("XDG_CACHE_HOME", home.0.join("cache"))
            .env_remove("ZDOTDIR")
            .output();
        let out = match ran {
            Err(e) if e.kind() == io::ErrorKind::NotFound && shell != "/bin/sh" => continue,
            ran => ran.unwrap(),
        };
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&want),
            "{shell}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!home.0.join("ran").exists(), "{shell} ran an argument");
    }
}

#[test]
fn a_host_is_never_an_option_or_a_command() {
    for bad in [
        "",
        " ",
        "-oProxyCommand=x",
        "a b",
        "user@-x",
        "ssh://-x",
        "ssh://",
        "user@",
        "$(x)",
        "`x`",
        "a;b",
        "a\nb",
        "a'b",
        "a\\b",
    ] {
        let failure = parse_host(bad).expect_err(bad);
        assert!(failure.message.contains("is not a host"), "{failure}");
        assert!(!failure.transient);
    }
    for good in ["box", "u@box", "ssh://u@box:22", "[::1]", "10.0.0.1"] {
        assert_eq!(parse_host(good).as_deref(), Ok(good));
    }
    assert_eq!(parse_host(" box\n").as_deref(), Ok("box"));
}

#[test]
fn commands_leave_the_host_key_check_to_the_user() {
    let env = Arc::new(Env::at(Path::new("/p")));
    let ssh = Ssh::new(env, "box", "").unwrap();
    let args = |command: &Command| -> Vec<String> {
        let args = command.as_std().get_args();
        args.map(|a| a.to_string_lossy().into_owned()).collect()
    };
    let mut plain = args(&ssh.command());
    assert!(plain.contains(&"BatchMode=yes".to_owned()), "{plain:?}");
    plain.extend(["--".to_owned(), "box".to_owned()]);
    check_arguments(&plain);
    check_arguments(&args(&ssh.script(KAGE, &["kage", "--", "-x"])));
}

#[test]
fn what_ssh_says_becomes_a_next_step() {
    let changed = "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\r\n\
        @    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\r\n\
        Host key for box has changed and you have requested strict checking.\r\n\
        Host key verification failed.\r\n";
    let unknown = "No ED25519 host key is known for box and you have requested strict checking.\r\n\
        Host key verification failed.\r\n";
    for (stderr, part, transient) in [
        (changed, "is not the one this computer knows", false),
        (unknown, "Run `ssh box` once in a terminal", false),
        (
            "Host key verification failed.\r\n",
            "does not know the host key",
            false,
        ),
        (
            "u@box: Permission denied (publickey,password,keyboard-interactive).\r\n",
            "`ssh-copy-id box`",
            false,
        ),
        (
            "Received disconnect from 10.0.0.1 port 22:2: Too many authentication failures\r\n",
            "refused the login",
            false,
        ),
        (
            "channel 2: open failed: administratively prohibited: open failed\r\n",
            "AllowStreamLocalForwarding yes",
            false,
        ),
        (
            "ssh: Could not resolve hostname box: nodename nor servname provided, or not known\r\n",
            "is not a known host",
            true,
        ),
        (
            "ssh: connect to host box port 22: Connection refused\r\n",
            "refuses ssh connections",
            true,
        ),
        (
            "ssh: connect to host box port 22: Operation timed out\r\n",
            "does not answer",
            true,
        ),
        (
            "Timeout, server box not responding.\r\n",
            "does not answer",
            true,
        ),
        (
            "Connection closed by 10.0.0.1 port 22\r\n",
            "try again",
            true,
        ),
    ] {
        let failure = Failure::of_ssh("box", stderr);
        assert!(failure.message.contains(part), "{stderr}: {failure}");
        assert_eq!(failure.transient, transient, "{stderr}");
        let last = stderr.trim_end().lines().next_back().unwrap();
        assert!(failure.line().ends_with(&format!("({last})")), "{failure}");
    }
}

#[test]
fn hosts_come_from_the_ssh_configuration_and_its_includes() {
    let dir = Fixture::new("remote-config");
    let env = Env::at(&dir.0);
    assert!(env.config_hosts().is_empty(), "no configuration");
    fs::create_dir(dir.0.join("conf.d")).unwrap();
    for (file, text) in [
        (
            "ssh_config",
            "# Host comment\nHost box other *.example.com !not\n  HostName 10.0.0.1\n\
             host = eq\nHost=\"quoted\"\nInclude conf.d/*.conf missing\nInclude=extra\n\
             Match host matched\nHost box last\n",
        ),
        ("conf.d/20.conf", "Host b\n"),
        ("conf.d/10.conf", "\tHOST a\n"),
        ("conf.d/.30.conf", "Host hidden\n"),
        ("conf.d/notes", "Host notes\n"),
        // A file that includes itself must end.
        ("extra", "Host e -oProxyCommand=x\nInclude extra\n"),
    ] {
        fs::write(dir.0.join(file), text).unwrap();
    }
    assert_eq!(
        env.config_hosts(),
        ["box", "other", "eq", "quoted", "a", "b", "e", "last"]
    );
}

#[test]
fn a_site_is_a_machine_and_a_directory() {
    let env = Arc::new(Env::at(Path::new("/p")));
    let over_ssh = |host: &str, data: &str| {
        let ssh = Ssh::new(env.clone(), host, "").unwrap();
        Site::remote(&env, Via::Ssh(ssh.into()), data.into())
    };
    let port = Port::new("box:9000", "s3cret", None).unwrap();
    let port = Site::remote(&env, Via::Port(port.into()), "/w/acme/kage-data".into());
    let local = Site::Local("/w/acme/kage-data".into());
    let site = over_ssh("box", "/w/acme/kage-data");

    // Two connections to one machine are the same project.
    let again = over_ssh("box", "/w/acme/kage-data");
    assert_eq!(site, again);
    assert_eq!(site.files(), again.files());
    let others = [
        over_ssh("other", "/w/acme/kage-data"),
        over_ssh("box", "/w/beta/kage-data"),
        over_ssh("box:9000", "/w/acme/kage-data"),
        port.clone(),
        local.clone(),
    ];
    for other in &others {
        assert_ne!(&site, other);
        assert_ne!(site.files(), other.files(), "{other:?}");
    }
    assert_ne!(others[2], port, "ssh and a control port of one name");
    assert_ne!(others[2].files(), port.files(), "separate saved tabs");

    assert_eq!(site.title(), "acme on box");
    assert_eq!(site.name(), "acme");
    assert_eq!(site.place(), "box:/w/acme");
    assert_eq!(site.host(), Some("box"));
    assert_eq!(site.local(), None);
    assert!(site.files().unwrap().starts_with("/p/remote-state"));
    assert_eq!(local.title(), "acme");
    assert_eq!(local.host(), None);
    assert_eq!(local.files().as_deref(), local.local());
    assert!(
        !format!("{port:?}").contains("s3cret"),
        "a token is not shown"
    );
}

#[test]
fn only_sockets_of_gone_apps_are_swept() {
    let dir = Fixture::new("remote-sweep");
    let env = Env::at(&dir.0);
    env.sweep();
    fs::create_dir(&env.sockets).unwrap();
    let mine = format!("r{}-0.s", process::id());
    for name in [
        mine.as_str(),
        "r999999-0.s",
        "r999999-1.c",
        "0123abcd.sock",
        "rx-1.s",
    ] {
        fs::write(env.sockets.join(name), "").unwrap();
    }
    env.sweep();
    let mut left = names(&env.sockets);
    left.sort();
    let mut want = vec!["0123abcd.sock".to_owned(), mine, "rx-1.s".to_owned()];
    want.sort();
    assert_eq!(left, want);
}

#[tokio::test]
async fn projects_are_listed_or_the_reason_is_told() {
    let m = Machine::new("list");
    let missing = m.ssh.list().await.unwrap_err();
    assert_eq!(
        missing.message,
        "There is no ~/kage on box. Correct the path of kage, or leave it empty to have it found."
    );
    assert!(!missing.transient);

    m.install(
        r#"[ "$*" = "--json project ls" ] || exit 2
echo '{"name":"acme","data":"/w/acme/kage-data","opened":5,"running":true,"proxy":null,"gui":false}'
echo '{"name":"beta","data":"/w/beta"}'
echo '{"meta":{"total":2}}'"#,
    );
    let listed = |name: &str, data: &str, opened, running| Listed {
        name: name.into(),
        data: data.into(),
        opened,
        running,
    };
    assert_eq!(
        m.ssh.list().await,
        Ok(vec![
            listed("acme", "/w/acme/kage-data", 5, true),
            listed("beta", "/w/beta", 0, false),
        ])
    );

    // A kage before `project`, and one before `project serve`.
    for error in [
        r#"unknown verb "project""#,
        "unrecognized subcommand 'serve'",
    ] {
        let json = json!({"error": {"code": "usage", "hint": "", "message": error}});
        m.install(&format!(
            "[ \"$*\" = --version ] && echo 'kage 1.0.0' && exit 0\necho {}\necho {} >&2\nexit 2",
            quote(&json.to_string()),
            quote(&format!("kage: error[usage]: {error}"))
        ));
        let old = m.ssh.list().await.unwrap_err();
        assert!(
            old.message.starts_with("Kage 1.0.0 on box is too old"),
            "{old}"
        );
        assert!(old.message.contains("Update Kage on box"), "{old}");
        assert!(!old.transient);
    }

    for (code, transient) in [("not_found", false), ("daemon_unavailable", true)] {
        m.install(&format!(
            r#"echo '{{"error":{{"code":"{code}","message":"no luck","hint":"try x"}}}}'; exit 4"#
        ));
        let failure = m.ssh.list().await.unwrap_err();
        assert_eq!(failure.message, "Kage on box: no luck (try x)");
        assert_eq!(failure.transient, transient);
    }

    fs::write(m.path("no-shell"), "").unwrap();
    let failure = m.ssh.list().await.unwrap_err();
    assert!(
        failure.message.contains("does not run commands"),
        "{failure}"
    );
    fs::write(m.path("down"), "u@box: Permission denied (publickey).\n").unwrap();
    for failure in [
        m.ssh.list().await.unwrap_err(),
        Tunnel::open(&m.ssh).await.unwrap_err(),
    ] {
        assert!(failure.message.contains("ssh-add"), "{failure}");
    }
}

#[tokio::test]
async fn a_lost_connection_comes_back_and_a_closed_one_leaves_nothing() {
    let m = Machine::new("drop");
    m.run_daemon(PROTOCOL);
    let started = m.start().await;
    assert_eq!(started.site.data(), m.data(), "as the daemon names it");
    assert_eq!(started.site.title(), "acme on box");
    let mut app = App::connect(started);
    app.connected().await;
    let first = m.pids();

    fs::write(
        m.path("down"),
        "ssh: connect to host box port 22: Connection refused\n",
    )
    .unwrap();
    kill(Pid::from_raw(first[0]), Signal::SIGKILL).unwrap();
    app.until(|c| matches!(c.problem, Some(ConnectError::Remote(_))))
        .await;
    assert_eq!(app.shown.state, ConnectionState::Reconnecting);
    let problem = app.shown.problem.as_ref().unwrap();
    let message = problem.message(app.shown.host());
    assert!(message.contains("box refuses ssh connections"), "{message}");
    m.nothing_left(first).await;

    fs::remove_file(m.path("down")).unwrap();
    app.connected().await;
    assert_eq!(app.shown.problem, None);
    let second = m.pids();
    assert_ne!(first[0], second[0], "a new login");

    app.monitor.abort();
    m.nothing_left(second).await;
    let calls = m.calls();
    for flag in ["-M", "forward"] {
        let some = calls.iter().filter(|c| c.iter().any(|a| a == flag)).count();
        assert!(some >= 2, "{flag}: {calls:?}");
    }
    for call in &calls {
        check_arguments(call);
    }
}

#[tokio::test]
async fn another_protocol_names_the_side_to_update() {
    for (protocol, side) in [
        (PROTOCOL - 1, "Update Kage on box"),
        (PROTOCOL + 1, "Update this app"),
    ] {
        let m = Machine::new(&format!("protocol{protocol}"));
        m.run_daemon(protocol);
        let mut app = App::connect(m.start().await);
        let error = ConnectError::Incompatible { server: protocol };
        let blocked = ConnectionState::Blocked(error.clone());
        app.until(|c| c.state == blocked).await;
        let message = error.message(app.shown.host());
        assert!(message.contains(side), "{message}");
        // Trying again changes nothing, so the connection is given up.
        app.monitor.await.unwrap();
        m.nothing_left(m.pids()).await;
    }
}

#[tokio::test]
async fn a_server_that_forwards_no_sockets_says_what_to_set() {
    let m = Machine::new("prohibited");
    m.run_daemon(PROTOCOL);
    fs::write(m.path("no-forward"), "").unwrap();
    let mut app = App::connect(m.start().await);
    app.until(|c| matches!(c.state, ConnectionState::Blocked(_)))
        .await;
    let message = app.shown.problem.as_ref().unwrap().message(Some("box"));
    assert!(
        message.contains("AllowStreamLocalForwarding yes"),
        "{message}"
    );
    app.monitor.await.unwrap();
    m.nothing_left(m.pids()).await;
}

#[tokio::test]
async fn files_are_copied_to_the_project_and_back() {
    let m = Machine::new("files");
    let site = m.site(m.data());
    let (imports, exports) = (m.data().join("imports"), m.data().join("exports"));
    // More than a pipe holds, and every byte value.
    let bytes: Vec<u8> = (0..300_000u32)
        .map(|i| (i % 251) as u8 ^ (i >> 8) as u8)
        .collect();
    let src = m.path("it's \\ a $(file) é.har");
    fs::write(&src, &bytes).unwrap();

    let staged = transfer::stage(site.clone(), src.clone()).await.unwrap();
    let copy = PathBuf::from(staged.arg());
    assert_eq!(copy.parent(), Some(imports.as_path()));
    assert!(
        staged.arg().ends_with("-it's \\ a $(file) é.har"),
        "{}",
        staged.arg()
    );
    assert!(fs::read(&copy).unwrap() == bytes, "the same bytes");
    for (path, mode) in [(&copy, 0o600), (&imports, 0o700)] {
        let got = fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(got, mode, "{}", path.display());
    }
    drop(staged);
    eventually("the copy is removed", || names(&imports).is_empty()).await;
    assert!(src.is_file(), "the source stays");

    let out = m.path("out");
    fs::create_dir(&out).unwrap();
    let dest = out.join("x.har");
    let write = |path: String| {
        let bytes = &bytes;
        async move { fs::write(path, bytes).map_err(|e| e.to_string()) }
    };
    transfer::export_staged(site.clone(), "har", dest.clone(), write)
        .await
        .unwrap();
    assert!(fs::read(&dest).unwrap() == bytes, "the same bytes");
    let nothing = |_: String| async { Ok(()) };
    let failed = transfer::export_staged(site.clone(), "har", out.join("y.har"), nothing).await;
    let failed = failed.unwrap_err();
    assert!(
        failed.starts_with("Could not read the file on box."),
        "{failed}"
    );
    assert_eq!(names(&out), ["x.har"], "no part of a failed copy");
    eventually("the exports are removed", || names(&exports).is_empty()).await;

    let kept = transfer::stage(site.clone(), src).await.unwrap().keep();
    let name = kept.to_string_lossy().into_owned();
    let size = bytes.len() as u64;
    assert!(read(Some(site.clone()), name.clone(), size).await.unwrap() == bytes);
    let large = read(Some(site.clone()), name, size - 1).await.unwrap_err();
    assert!(large.contains("too large"), "{large}");
    let here = fetch(site.clone(), kept.clone()).await.unwrap();
    assert!(
        here.starts_with(site.files().unwrap()),
        "{}",
        here.display()
    );
    assert!(fs::read(&here).unwrap() == bytes, "the same bytes");
    fs::remove_file(&kept).unwrap();

    // Large enough to be under way when its first bytes are seen; it takes no space here.
    let big = m.path("big.har");
    fs::File::create(&big).unwrap().set_len(1 << 30).unwrap();
    tokio::select! {
        biased;
        staged = transfer::stage(site, big) => {
            panic!("copied before it was cancelled: {:?}", staged.map(|s| s.arg()));
        }
        () = eventually("the copy begins", || !names(&imports).is_empty()) => (),
    }
    eventually("the cancelled copy is removed", || {
        names(&imports).is_empty()
    })
    .await;
}

#[tokio::test]
async fn quit_cleans_open_imports_but_reconnect_preserves_live_and_kept_files() {
    let m = Machine::new("quit");
    let site = m.site(m.data());
    let src = m.path("account's $files.csv");
    fs::write(&src, "private").unwrap();
    let kept = transfer::stage(site.clone(), src.clone())
        .await
        .unwrap()
        .keep();
    let open = transfer::stage_import(site.clone(), src.clone())
        .await
        .unwrap();
    let other = transfer::stage_import(site.clone(), src.clone())
        .await
        .unwrap();
    let ordinary = m.data().join("imports/tmp-user.csv");
    fs::write(&ordinary, "unrelated").unwrap();
    transfer::cleanup_remote(&site, transfer::Cleanup::Reconnect).await;
    assert_eq!(fs::read(&open.path).unwrap(), b"private");
    transfer::cleanup_remote(&site, transfer::Cleanup::Quit).await;
    assert!(
        !open.path.exists() && !other.path.exists(),
        "the panel is still holding both copies"
    );
    assert_eq!(fs::read(kept).unwrap(), b"private");
    assert_eq!(fs::read(ordinary).unwrap(), b"unrelated");
    assert_eq!(fs::read(src).unwrap(), b"private");
}

#[tokio::test]
async fn a_project_without_writable_state_can_still_clean_up_its_imports() {
    let m = Machine::new("no-state");
    let site = m.site(m.data());
    fs::write(m.path("remote-state"), "not a directory").unwrap();
    let source = m.path("accounts.csv");
    fs::write(&source, "private").unwrap();
    let open = transfer::stage_import(site.clone(), source).await.unwrap();
    assert!(open.path.is_file());
    transfer::cleanup_remote(&site, transfer::Cleanup::Quit).await;
    assert!(!open.path.exists());
}

#[tokio::test]
async fn next_connection_removes_imports_left_by_a_failed_cleanup() {
    let m = Machine::new("orphan");
    let site = m.site(m.data());
    let src = m.path("accounts.csv");
    fs::write(&src, "private").unwrap();
    let stage = transfer::stage_import(site.clone(), src).await.unwrap();
    let path = stage.path.clone();
    let receipts = m.ssh.pending_dirs(&site).0.unwrap().join("imports");
    let receipt = receipts.join(&names(&receipts)[0]);
    fs::write(m.path("down"), "connection refused").unwrap();
    drop(stage);
    eventually("the unsuccessful cleanup releases the receipt", || {
        fs::File::open(&receipt).is_ok_and(|file| file.try_lock().is_ok())
    })
    .await;
    assert!(path.is_file());
    fs::remove_file(m.path("down")).unwrap();
    m.run_daemon(PROTOCOL);
    let mut app = App::connect(m.start().await);
    app.connected().await;
    eventually("the next connection removes the abandoned copy", || {
        !path.exists() && !receipt.exists()
    })
    .await;
    app.monitor.abort();
    m.nothing_left(m.pids()).await;
}

#[tokio::test]
async fn a_stalled_copy_releases_its_partial_file() {
    let m = Machine::new("stalled");
    let dir = m.path("out");
    fs::create_dir(&dir).unwrap();
    let dest = dir.join("saved");
    let activity = CopyActivity::default();
    let (mut source, reader) = tokio::io::duplex(32);
    source.write_all(b"only the beginning").await.unwrap();
    let work = async {
        let (_part, mut file) = Partial::create(&dest).unwrap();
        activity.copy(reader, &mut file).await
    };
    let error = activity
        .wait("box", Duration::from_millis(25), work)
        .await
        .unwrap_err();
    assert!(error.transient && error.message.contains("try again"));
    assert!(names(&dir).is_empty());
}

#[tokio::test]
async fn a_failed_download_does_not_wait_for_a_blocked_writer() {
    let m = Machine::new("blocked");
    // The login banner exceeds the limit, then the login waits with its stderr still open.
    write_program(
        &m.env.ssh,
        "#!/bin/sh\ndd if=/dev/zero bs=65536 count=3 2>/dev/null\nexec sleep 15\n",
    );
    let dir = m.path("out");
    fs::create_dir(&dir).unwrap();
    let dest = dir.join("saved");
    fs::write(&dest, "original").unwrap();
    let result = timeout(
        Duration::from_secs(3),
        m.ssh.download(Path::new("unused"), &dest),
    )
    .await
    .expect("does not wait for the blocked writer");
    assert!(result.unwrap_err().message.contains("login shell"));
    assert_eq!(fs::read(&dest).unwrap(), b"original");
    assert_eq!(names(&dir), ["saved"]);
}

#[tokio::test]
async fn a_control_port_carries_no_files() {
    let env = Env::at(Path::new("/p"));
    for (addr, token) in [
        ("", "t"),
        ("box", "t"),
        (":9000", "t"),
        ("box:port", "t"),
        ("u@box:9000", "t"),
        ("box:9000/x", "t"),
        ("box:9000", " "),
        ("box:9000", "two\nlines"),
    ] {
        assert!(Port::new(addr, token, None).is_err(), "{addr:?} {token:?}");
    }
    let port = Port::new(" http://127.0.0.1:9000/ ", " t\n", None).unwrap();
    assert_eq!(port.addr, "127.0.0.1:9000");
    let site = Site::remote(&env, Via::Port(port.into()), "/w/acme/kage-data".into());
    let call = |_: String| async { Ok(()) };
    for refused in [
        transfer::stage(site.clone(), "/x.har".into())
            .await
            .map(drop),
        transfer::export_staged(site.clone(), "har", "/p/x".into(), call).await,
        read(Some(site.clone()), "/x".into(), 1).await.map(drop),
        fetch(site, "/x".into()).await.map(drop),
    ] {
        let refused = refused.unwrap_err();
        assert!(refused.contains("Open the project over ssh"), "{refused}");
    }
}

/// Stops the daemon of a project also when a test fails.
struct StopDaemon {
    kage: PathBuf,
    data: PathBuf,
}

impl Drop for StopDaemon {
    fn drop(&mut self) {
        let _ = process::Command::new(&self.kage)
            .arg("--data")
            .arg(&self.data)
            .args(["daemon", "stop", "--force"])
            .output();
    }
}

/// Needs built binaries: `cargo build -p kage -p kage-daemon`, then
/// `cargo test -p kage-desktop remote_project_with_the_real -- --ignored`. `KAGE_BIN_DIR` names
/// another directory than `target/debug`.
#[tokio::test]
#[ignore = "needs built kage and kaged"]
async fn remote_project_with_the_real_binaries() {
    let m = Machine::new("e2e");
    let bin = std::env::var_os("KAGE_BIN_DIR").map_or_else(
        || Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/debug"),
        PathBuf::from,
    );
    let bin = bin.canonicalize().expect("the directory of kage and kaged");
    fs::create_dir(m.path("t")).unwrap();
    m.install(&format!(
        r#"BIN={}
HOME="$D/home" XDG_STATE_HOME="$D/state" KAGE_CONFIG_DIR="$D/config" TMPDIR="$D/t" KAGED="$BIN/kaged"
export HOME XDG_STATE_HOME KAGE_CONFIG_DIR TMPDIR KAGED
unset XDG_RUNTIME_DIR KAGE_DATA KAGE_SESSION KAGE_REMOTE
exec "$BIN/kage" "$@""#,
        quote(&bin.to_string_lossy())
    ));
    let data = m.path("home/my work/new/kage-data");
    let _stop = StopDaemon {
        kage: m.path("home/kage"),
        data: data.clone(),
    };

    let site = m.site("~/my work/new".into());
    let refused = daemon::start(&m.env, site.clone(), None, false).await;
    let refused = refused.err().expect("there is no project yet");
    assert!(refused.message.starts_with("Kage on box: "), "{refused}");
    let started = daemon::start(&m.env, site, None, true)
        .await
        .expect("create");
    let site = started.site.clone();
    assert_eq!(site.data(), data);
    assert_eq!(site.title(), "new on box");
    let mut app = App::connect(started);
    app.connected().await;
    let info = app.shown.info.as_ref().unwrap();
    let (pid, endpoint) = (info.pid, info.endpoint.clone());

    let (tx, mut updates) = mpsc::channel(64);
    let keys = daemon::session_keys(&site);
    let feed = tokio::spawn(live::run(endpoint, keys, 0, 1, tx));
    let mut api = loop {
        match updates.recv().await.expect("a feed").1 {
            live::LiveUpdate::Ready(api) => break api,
            live::LiveUpdate::Lost(e) => panic!("feed lost: {e}"),
            _ => (),
        }
    };
    // The feed waits for a reader.
    tokio::spawn(async move { while updates.recv().await.is_some() {} });
    let har = json!({"log": {"version": "1.2", "creator": {"name": "t", "version": "1"}, "entries": [{
        "startedDateTime": "2026-01-01T00:00:00.000Z", "time": 1,
        "request": {"method": "GET", "url": "http://remote.test/a", "httpVersion": "HTTP/1.1",
            "headers": [], "queryString": [], "cookies": [], "headersSize": -1, "bodySize": 0},
        "response": {"status": 200, "statusText": "OK", "httpVersion": "HTTP/1.1", "headers": [],
            "cookies": [], "content": {"size": 2, "mimeType": "text/plain", "text": "hi"},
            "redirectURL": "", "headersSize": -1, "bodySize": 2},
        "cache": {}, "timings": {"send": 0, "wait": 1, "receive": 0}}]}});
    fs::write(m.path("in.har"), har.to_string()).unwrap();
    let staged = transfer::stage(site.clone(), m.path("in.har"))
        .await
        .unwrap();
    let args = json!({"file": staged.arg()});
    let imported: Value = live::call(&mut api, false, "import.har", args)
        .await
        .unwrap();
    assert_eq!(imported["imported"], 1, "{imported}");
    drop(staged);
    let imports = data.join("imports");
    eventually("the copy is removed", || names(&imports).is_empty()).await;
    let export = |out: String| async move {
        live::call::<Value>(&mut api, false, "export.har", json!({"out": out})).await
    };
    let dest = m.path("out.har");
    transfer::export_staged(site.clone(), "har", dest.clone(), export)
        .await
        .unwrap();
    let out: Value = serde_json::from_slice(&fs::read(&dest).unwrap()).unwrap();
    assert_eq!(
        out["log"]["entries"][0]["request"]["url"],
        "http://remote.test/a"
    );
    let exports = data.join("exports");
    eventually("the export is moved", || names(&exports).is_empty()).await;

    // The daemon outlives the connection.
    feed.abort();
    app.monitor.abort();
    m.nothing_left(m.pids()).await;
    let listed = m.ssh.list().await.unwrap();
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert!(listed[0].running && listed[0].name == "new" && listed[0].data == data);
    let started = daemon::start(&m.env, site.clone(), None, false)
        .await
        .expect("again");
    let mut app = App::connect(started);
    app.connected().await;
    let info = app.shown.info.as_ref().unwrap();
    assert_eq!(info.pid, pid, "the same daemon");

    let left = daemon::stop_remote(&site, &info.endpoint, true, "test").await;
    assert_eq!(left, Ok(Vec::new()));
    app.monitor.abort();
    m.nothing_left(m.pids()).await;
}
