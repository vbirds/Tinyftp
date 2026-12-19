#!/usr/bin/env python3
"""End-to-end tests for tinyftpd. Must run as root on Linux (see tests/run.sh).

usage: e2e.py <path-to-tinyftpd-binary> [unittest args]
"""
import ftplib
import io
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest

BIN = None
USER, PASSWD = "tftpuser", "S3cret-pass"
HOST = "127.0.0.1"
_next_port = [2100]


def setup_account():
    """Create the test account; returns True if it did not exist before."""
    created = subprocess.call(["id", USER], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) != 0
    if created:
        subprocess.check_call(["useradd", "-m", "-s", "/bin/bash", USER])
    subprocess.check_call("echo '%s:%s' | chpasswd" % (USER, PASSWD), shell=True)
    return created


class Server:
    def __init__(self, **conf):
        self.port = _next_port[0]
        _next_port[0] += 1
        self.dir = tempfile.mkdtemp(prefix="tftp-")
        os.makedirs(os.path.join(self.dir, "bin"))
        base = {"listen_port": self.port, "listen_address": HOST, "max_clients": 50,
                "max_per_ip": 5, "idle_session_timeout": 30, "local_umask": "022",
                "upload_max_rate": 0, "download_max_rate": 0}
        base.update(conf)
        base = {k: v for k, v in base.items() if v is not None}   # None => leave the option out
        self.conf = os.path.join(self.dir, "tinyftpd.conf")
        with open(self.conf, "w") as f:
            for k, v in base.items():
                f.write("%s=%s\n" % (k, v))
        self.log = open(os.path.join(self.dir, "log"), "w")
        self.proc = subprocess.Popen([BIN, "-c", self.conf], cwd=os.path.join(self.dir, "bin"),
                                     stdout=self.log, stderr=subprocess.STDOUT)
        for _ in range(50):
            try:
                socket.create_connection((HOST, self.port), 0.2).close()
                time.sleep(0.2)  # let the session of the probe die
                return
            except OSError:
                time.sleep(0.1)
        raise RuntimeError("server did not start:\n" + open(os.path.join(self.dir, "log")).read())

    def alive(self):
        return self.proc.poll() is None

    def log_text(self):
        self.log.flush()
        with open(os.path.join(self.dir, "log")) as f:
            return f.read()

    def stop(self):
        if self.alive():
            self.proc.terminate()
            try:
                self.proc.wait(3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.log.close()
        with open(os.path.join(self.dir, "log")) as f:
            text = f.read()
        if "Sanitizer" in text or "runtime error" in text:
            sys.stderr.write("\n===== server log (%s) =====\n%s\n" % (self.dir, text[-6000:]))
        shutil.rmtree(self.dir, ignore_errors=True)


class Raw:
    """Minimal line oriented FTP control connection."""
    def __init__(self, srv, timeout=5):
        self.s = socket.create_connection((HOST, srv.port), timeout)
        self.f = self.s.makefile("rb")
        self.greeting = self.read()

    def read(self):
        line = self.f.readline().decode("latin1").rstrip("\r\n")
        if len(line) >= 4 and line[3] == "-":        # multi-line reply: read until "NNN <text>"
            end = line[:3] + " "
            while not line.startswith(end):
                nxt = self.f.readline().decode("latin1").rstrip("\r\n")
                if not nxt and not line:
                    break
                line = nxt
        return line

    def cmd(self, text):
        self.s.sendall(text.encode("latin1") + b"\r\n")
        return self.read()

    def code(self, text):
        r = self.cmd(text)
        return int(r[:3]) if r[:3].isdigit() else 0

    def login(self):
        assert self.code("USER " + USER) == 331
        assert self.code("PASS " + PASSWD) == 230

    def closed(self):
        try:
            return self.s.recv(1) == b""
        except (socket.timeout, ConnectionError):
            return False

    def close(self):
        # makefile() holds its own reference to the socket: close both or the connection stays open
        self.f.close()
        try:
            self.s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.s.close()


def ftp_login(srv, passive=True):
    f = ftplib.FTP()
    f.connect(HOST, srv.port, timeout=10)
    f.login(USER, PASSWD)
    f.set_pasv(passive)
    return f


class Base(unittest.TestCase):
    conf = {}

    @classmethod
    def setUpClass(cls):
        cls.srv = Server(**cls.conf)

    @classmethod
    def tearDownClass(cls):
        cls.srv.stop()

    def tearDown(self):
        self.assertTrue(self.srv.alive(), "server main process died")


class TestAuth(Base):
    def test_commands_rejected_before_login(self):
        marker = "/tmp/pre-auth-marker"
        if os.path.exists(marker):
            os.rmdir(marker)
        c = Raw(self.srv)
        try:
            for cmd in ("MKD " + marker, "RETR /etc/shadow", "STOR /tmp/x", "DELE /etc/hostname",
                        "CWD /", "PWD", "LIST", "PASV", "PORT 127,0,0,1,200,10", "RNFR /etc/hostname",
                        "SIZE /etc/passwd", "REST 1", "STAT"):
                self.assertEqual(c.code(cmd), 530, cmd)
        finally:
            c.close()
        self.assertFalse(os.path.exists(marker), "MKD executed before login")

    def test_pass_without_user(self):
        c = Raw(self.srv)
        self.assertEqual(c.code("PASS whatever"), 503)
        c.close()

    def test_root_denied_even_with_correct_password(self):
        subprocess.check_call("echo 'root:R00t-test-pw' | chpasswd", shell=True)
        c = Raw(self.srv)
        self.assertEqual(c.code("USER root"), 331)
        self.assertEqual(c.code("PASS R00t-test-pw"), 530)
        self.assertEqual(c.code("PWD"), 530)
        c.close()

    def test_unknown_user_looks_like_known_user(self):
        c = Raw(self.srv)
        self.assertEqual(c.code("USER no_such_user_xyz"), 331)
        self.assertEqual(c.code("PASS x"), 530)
        c.close()

    def test_login_attempt_limit(self):
        c = Raw(self.srv)
        for _ in range(3):
            c.code("USER " + USER)
            c.code("PASS wrong")
        self.assertTrue(c.closed(), "connection must be closed after 3 failed logins")
        c.close()

    def test_login_ok_and_relogin_rejected(self):
        c = Raw(self.srv)
        c.login()
        self.assertEqual(c.code("USER " + USER), 530)
        self.assertEqual(c.code("PWD"), 257)
        c.close()

    def test_privileges_dropped_after_login(self):
        import pwd
        uid = pwd.getpwnam(USER).pw_uid
        c = Raw(self.srv)
        c.login()
        time.sleep(0.2)
        found = False
        for pid in filter(str.isdigit, os.listdir("/proc")):
            try:
                st = open("/proc/%s/status" % pid).read()
            except OSError:
                continue
            if "Name:\ttinyftp" not in st:
                continue
            ids = [l for l in st.splitlines() if l.startswith("Uid:")][0].split()[1:]
            if ids == [str(uid)] * 4:
                found = True
        c.close()
        self.assertTrue(found, "no tinyftpd process with real=effective=saved uid == user")


class TestRobustness(Base):
    def test_long_command_does_not_crash(self):
        for n in (31, 32, 33, 64, 200, 900):
            c = Raw(self.srv)
            c.s.sendall(b"A" * n + b"\r\n")
            try:
                r = c.read()
                self.assertTrue(r.startswith("500"), r)
            except (ConnectionError, AssertionError):
                raise
            finally:
                c.close()
        c = Raw(self.srv)   # server still serves
        self.assertEqual(c.code("NOOP"), 200)
        c.close()

    def test_long_argument_does_not_crash(self):
        c = Raw(self.srv)
        c.login()
        for cmd in ("RETR ", "MKD ", "SIZE ", "CWD ", "STAT "):
            c.s.sendall((cmd + "B" * 1000 + "\r\n").encode())
            c.read()
        self.assertEqual(c.code("NOOP"), 200)
        c.close()

    def test_empty_line(self):
        c = Raw(self.srv)
        c.s.sendall(b"\r\n")
        self.assertTrue(c.read().startswith("500"))
        self.assertEqual(c.code("NOOP"), 200)
        c.close()


class TestPort(Base):
    def setUp(self):
        self.c = Raw(self.srv)
        self.c.login()

    def tearDown(self):
        self.c.close()
        super().tearDown()

    def test_bounce_to_other_host_rejected(self):
        self.assertEqual(self.c.code("PORT 10,1,2,3,200,10"), 500)

    def test_privileged_port_rejected(self):
        self.assertEqual(self.c.code("PORT 127,0,0,1,0,25"), 500)

    def test_malformed_rejected(self):
        for arg in ("1,2,3", "a,b,c,d,e,f", "127,0,0,1,300,5", "127,0,0,1,1", ""):
            self.assertEqual(self.c.code("PORT " + arg), 501, arg)

    def test_valid_port_accepted(self):
        self.assertEqual(self.c.code("PORT 127,0,0,1,200,10"), 200)


class TestCommands(Base):
    def test_filename_with_spaces(self):
        f = ftp_login(self.srv)
        name = "my file  with spaces.txt"
        f.storbinary("STOR " + name, io.BytesIO(b"hello"))
        self.assertIn(name, f.nlst())
        buf = io.BytesIO()
        f.retrbinary("RETR " + name, buf.write)
        self.assertEqual(buf.getvalue(), b"hello")
        self.assertEqual(f.size(name), 5)
        f.rename(name, "renamed file.txt")
        f.delete("renamed file.txt")
        f.quit()

    def test_mkd_long_name_ok(self):
        c = Raw(self.srv)
        c.login()
        c.s.sendall(("MKD " + "d" * 300 + "\r\n").encode())
        self.assertTrue(c.read()[:3] in ("257", "550"))
        c.close()


def pasv_connect(c):
    r = c.cmd("PASV")
    assert r.startswith("227"), r
    nums = [int(x) for x in r[r.index("(") + 1:r.index(")")].split(",")]
    return socket.create_connection((".".join(map(str, nums[:4])), nums[4] * 256 + nums[5]), 5)


def read_all(sock):
    chunks = []
    while True:
        d = sock.recv(65536)
        if not d:
            return b"".join(chunks)
        chunks.append(d)


def user_file(name):
    import pwd
    return os.path.join(pwd.getpwnam(USER).pw_dir, name)


def put_file(name, data, mode="w"):
    """Create a file in the test user's home, owned by the test user."""
    import pwd
    path = user_file(name)
    pw = pwd.getpwnam(USER)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, mode) as f:
        f.write(data)
    os.chown(path, pw.pw_uid, pw.pw_gid)
    return path


class TestTransfer(Base):
    """File transfers in both passive and active mode."""
    DATA = os.urandom(3 * 1024 * 1024 + 123)

    def roundtrip(self, passive):
        f = ftp_login(self.srv, passive)
        name = "rt-%s.bin" % ("pasv" if passive else "port")
        f.storbinary("STOR " + name, io.BytesIO(self.DATA))
        self.assertEqual(f.size(name), len(self.DATA))
        buf = io.BytesIO()
        f.retrbinary("RETR " + name, buf.write)
        self.assertEqual(buf.getvalue(), self.DATA)
        f.delete(name)
        f.quit()

    def test_roundtrip_passive(self):
        self.roundtrip(True)

    def test_roundtrip_active(self):
        self.roundtrip(False)

    def test_download_resume(self):
        f = ftp_login(self.srv)
        f.storbinary("STOR resume.bin", io.BytesIO(self.DATA))
        buf = io.BytesIO()
        f.retrbinary("RETR resume.bin", buf.write, rest=1000)
        self.assertEqual(buf.getvalue(), self.DATA[1000:])
        buf = io.BytesIO()
        f.retrbinary("RETR resume.bin", buf.write, rest=len(self.DATA) + 50)   # beyond EOF
        self.assertEqual(buf.getvalue(), b"")
        f.quit()

    def test_upload_resume_and_append_and_overwrite(self):
        f = ftp_login(self.srv)
        f.storbinary("STOR part.bin", io.BytesIO(b"0123456789"))
        f.storbinary("STOR part.bin", io.BytesIO(b"ABCDE"), rest=5)       # REST + STOR
        self.assertEqual(open(user_file("part.bin"), "rb").read(), b"01234ABCDE")
        f.storbinary("APPE part.bin", io.BytesIO(b"xyz"))                 # APPE
        self.assertEqual(open(user_file("part.bin"), "rb").read(), b"01234ABCDExyz")
        f.storbinary("STOR part.bin", io.BytesIO(b"new"))                 # truncates
        self.assertEqual(open(user_file("part.bin"), "rb").read(), b"new")
        f.quit()

    def test_stor_without_data_connection_keeps_old_file(self):
        c = Raw(self.srv)
        c.login()
        path = user_file("keep.txt")
        put_file("keep.txt", "precious")
        self.assertEqual(c.code("STOR keep.txt"), 425)
        self.assertEqual(open(path).read(), "precious")
        self.assertEqual(c.code("NOOP"), 200)
        c.close()

    def test_retr_errors_keep_session_usable(self):
        c = Raw(self.srv)
        c.login()
        put_file("exists.txt", "data")
        d = pasv_connect(c)
        self.assertEqual(c.code("RETR no-such-file"), 550)
        self.assertEqual(c.code("RETR /"), 550)                  # not a regular file
        # the passive listener is still pending and can be used afterwards
        self.assertEqual(c.code("RETR exists.txt"), 150)
        self.assertEqual(read_all(d), b"data")
        self.assertEqual(c.read()[:3], "226")
        # PASV is single use: a second transfer needs a new PASV/PORT
        self.assertEqual(c.code("RETR exists.txt"), 425)
        for _ in range(3):
            d = pasv_connect(c)
            self.assertEqual(c.code("RETR exists.txt"), 150)
            self.assertEqual(read_all(d), b"data")
            self.assertEqual(c.read()[:3], "226")
        c.close()

    def test_pasv_then_port_uses_port(self):
        f = ftp_login(self.srv, passive=False)
        f.sendcmd("PASV")                 # leave a pending passive listener behind
        f.storbinary("STOR mix.txt", io.BytesIO(b"abc"))   # ftplib sends PORT first
        buf = io.BytesIO()
        f.retrbinary("RETR mix.txt", buf.write)
        self.assertEqual(buf.getvalue(), b"abc")
        f.quit()

    def test_list_variants(self):
        f = ftp_login(self.srv)
        home = os.path.dirname(user_file("x"))
        put_file(".hidden", "h")
        put_file("sub/inner.txt", "i")
        names = f.nlst()
        self.assertIn("sub", names)
        self.assertNotIn(".hidden", names)
        self.assertIn(".hidden", f.nlst("-a"))
        self.assertEqual(f.nlst("sub"), ["inner.txt"])
        lines = []
        f.retrlines("LIST sub", lines.append)
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith("-rw") and lines[0].endswith("inner.txt"), lines[0])
        lines = []
        f.retrlines("LIST -la", lines.append)
        self.assertTrue(any(l.endswith(" .hidden") for l in lines))
        with self.assertRaises(ftplib.error_perm):
            f.retrlines("LIST no-such-dir", lambda l: None)
        f.quit()

    def test_simple_commands(self):
        c = Raw(self.srv)
        c.login()
        self.assertEqual(c.code("TYPE I"), 200)
        self.assertEqual(c.code("TYPE A"), 200)
        self.assertEqual(c.code("TYPE X"), 500)
        self.assertEqual(c.code("STRU F"), 200)
        self.assertEqual(c.code("STRU R"), 504)
        self.assertEqual(c.code("MODE S"), 200)
        self.assertEqual(c.code("MODE B"), 504)
        self.assertEqual(c.code("SITE CHMOD 777 x"), 502)
        self.assertEqual(c.code("REST abc"), 501)
        self.assertEqual(c.code("REST -5"), 501)
        self.assertEqual(c.code("REST 12"), 350)
        self.assertEqual(c.code("OPTS UTF8 ON"), 200)
        self.assertEqual(c.code("OPTS FOO"), 501)
        self.assertEqual(c.code("RNTO x"), 503)
        self.assertEqual(c.code("RNFR no-such"), 550)
        self.assertEqual(c.code("XMKD xdir"), 257)
        self.assertEqual(c.code("XRMD xdir"), 250)
        put_file("m.txt", "x")
        r = c.cmd("MDTM m.txt")
        self.assertTrue(r.startswith("213 ") and len(r) == 18, r)
        self.assertEqual(c.code("MDTM no-such"), 550)
        self.assertEqual(c.code("PWD"), 257)
        self.assertEqual(c.code("STAT"), 211)
        self.assertEqual(c.code("STAT m.txt"), 213)
        self.assertEqual(c.code("STAT no-such"), 550)
        self.assertEqual(c.code("BOGUS"), 500)
        c.close()

    def test_feat_matches_implementation(self):
        c = Raw(self.srv)
        c.s.sendall(b"FEAT\r\n")
        lines = []
        while True:
            l = c.f.readline().decode().rstrip("\r\n")
            lines.append(l)
            if l.startswith("211 "):
                break
        feats = {l.strip() for l in lines[1:-1]}
        self.assertEqual(feats, {"EPRT", "EPSV", "PASV", "MDTM", "REST STREAM", "SIZE", "UTF8"})
        c.close()

    def test_epsv_and_eprt(self):
        c = Raw(self.srv)
        c.login()
        put_file("e.txt", "ext")
        r = c.cmd("EPSV")
        self.assertTrue(r.startswith("229"), r)
        port = int(r[r.index("(|||") + 4:r.index("|)")])
        d = socket.create_connection((HOST, port), 5)
        self.assertEqual(c.code("RETR e.txt"), 150)
        self.assertEqual(read_all(d), b"ext")
        self.assertEqual(c.read()[:3], "226")
        self.assertEqual(c.code("EPSV 2"), 522)
        # EPRT
        ls = socket.socket()
        ls.bind((HOST, 0))
        ls.listen(1)
        ls.settimeout(5)
        self.assertEqual(c.code("EPRT |1|127.0.0.1|%d|" % ls.getsockname()[1]), 200)
        self.assertEqual(c.code("RETR e.txt"), 150)
        conn, _ = ls.accept()
        self.assertEqual(read_all(conn), b"ext")
        self.assertEqual(c.read()[:3], "226")
        self.assertEqual(c.code("EPRT |2|::1|5000|"), 522)
        self.assertEqual(c.code("EPRT |1|10.9.9.9|5000|"), 500)     # bounce
        self.assertEqual(c.code("EPRT garbage"), 501)
        c.close()


class TestDisabledModes(Base):
    conf = {"pasv_enable": "NO", "port_enable": "NO"}

    def test_disabled(self):
        c = Raw(self.srv)
        c.login()
        for cmd in ("PASV", "EPSV", "PORT 127,0,0,1,200,10", "EPRT |1|127.0.0.1|5000|"):
            self.assertEqual(c.code(cmd), 502, cmd)
        c.close()


class TestRateLimit(Base):
    conf = {"download_max_rate": 300000, "upload_max_rate": 300000}

    def test_download_and_upload_are_throttled(self):
        f = ftp_login(self.srv)
        data = os.urandom(900000)
        t = time.time()
        f.storbinary("STOR slow.bin", io.BytesIO(data))
        up = time.time() - t
        t = time.time()
        buf = io.BytesIO()
        f.retrbinary("RETR slow.bin", buf.write)
        down = time.time() - t
        self.assertEqual(buf.getvalue(), data)
        self.assertGreater(up, 2.0, "upload not throttled: %.2fs" % up)
        self.assertGreater(down, 2.0, "download not throttled: %.2fs" % down)
        self.assertLess(up, 8)
        self.assertLess(down, 8)
        f.quit()


class TestAbort(Base):
    conf = {"download_max_rate": 100000}

    def test_abor_during_download(self):
        c = Raw(self.srv, timeout=10)
        c.login()
        put_file("big.bin", os.urandom(3000000), "wb")
        d = pasv_connect(c)
        self.assertEqual(c.code("RETR big.bin"), 150)
        got = d.recv(1000)
        self.assertTrue(got)
        c.s.send(b"ABOR\r\n", socket.MSG_OOB)
        self.assertEqual(c.read()[:3], "426")
        self.assertEqual(c.read()[:3], "226")
        d.close()
        self.assertEqual(c.code("NOOP"), 200)
        c.close()


class TestTimeouts(Base):
    conf = {"idle_session_timeout": 2, "data_connection_timeout": 2}

    def test_idle_timeout(self):
        c = Raw(self.srv, timeout=10)
        c.login()
        self.assertTrue(c.read().startswith("421"))
        self.assertTrue(c.closed())
        c.close()

    def test_data_timeout(self):
        c = Raw(self.srv, timeout=15)
        c.login()
        d = pasv_connect(c)
        self.assertEqual(c.code("STOR stall.bin"), 150)
        d.send(b"some data")          # then stall: no more data, no close
        t = time.time()
        r = c.read()
        self.assertTrue(r.startswith("421"), r)
        self.assertLess(time.time() - t, 8)
        d.close()
        c.close()


class TestLocking(Base):
    conf = {"upload_max_rate": 100000}

    def test_download_of_file_being_uploaded_is_refused(self):
        import threading
        up = Raw(self.srv, timeout=15)
        up.login()
        d = pasv_connect(up)
        self.assertEqual(up.code("STOR locked.bin"), 150)

        def feed():
            try:
                d.sendall(os.urandom(300000))
                d.close()
            except OSError:
                pass
        th = threading.Thread(target=feed)
        th.start()
        time.sleep(0.5)
        other = Raw(self.srv)
        other.login()
        pasv_connect(other)
        self.assertEqual(other.code("RETR locked.bin"), 550)
        other.close()
        th.join()
        self.assertTrue(up.read().startswith("226"))
        up.close()


class TestPasvRange(Base):
    conf = {"pasv_min_port": 40100, "pasv_max_port": 40102}

    def test_ports_stay_in_range_and_exhaust(self):
        ports = set()
        for _ in range(10):
            c = Raw(self.srv)
            c.login()
            r = c.cmd("PASV")
            nums = [int(x) for x in r[r.index("(") + 1:r.index(")")].split(",")]
            ports.add(nums[4] * 256 + nums[5])
            c.close()
            time.sleep(0.1)
        self.assertTrue(ports <= {40100, 40101, 40102}, ports)

        held = []                      # three sessions hold all three ports
        for _ in range(3):
            c = Raw(self.srv)
            c.login()
            self.assertEqual(c.code("PASV"), 227)
            held.append(c)
        c = Raw(self.srv)
        c.login()
        self.assertEqual(c.code("PASV"), 550)       # range exhausted
        self.assertEqual(c.code("EPSV"), 550)
        held[0].close()                              # freeing one makes PASV work again
        time.sleep(0.5)
        self.assertEqual(c.code("PASV"), 227)
        for h in held:
            h.close()
        c.close()


class TestConfigValidation(unittest.TestCase):
    def run_with(self, text):
        d = tempfile.mkdtemp(prefix="tftp-conf-")
        try:
            path = os.path.join(d, "t.conf")
            open(path, "w").write(text)
            p = subprocess.run([BIN, "-c", path], capture_output=True, timeout=5, text=True)
            return p.returncode, p.stderr
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_bad_configs_are_rejected(self):
        for text in ("pasv_min_port=40000\n", "pasv_min_port=40010\npasv_max_port=40000\n",
                     "listen_port=70000\n", "local_umask=0999\n", "bogus=1\n",
                     "download_max_rate=99999999999\n", "max_clients=abc\n"):
            rc, err = self.run_with(text)
            self.assertNotEqual(rc, 0, text)
            self.assertIn("tinyftpd", err, text)

    def test_missing_config_file(self):
        p = subprocess.run([BIN, "-c", "/nonexistent/x.conf"], capture_output=True, timeout=5, text=True)
        self.assertNotEqual(p.returncode, 0)


class TestLogging(Base):
    def test_events_are_logged_and_sanitized(self):
        f = ftp_login(self.srv)
        f.storbinary("STOR logged.txt", io.BytesIO(b"12345"))
        f.retrbinary("RETR logged.txt", lambda b: None)
        f.mkd("logdir")
        f.rmd("logdir")
        f.rename("logged.txt", "logged2.txt")
        f.delete("logged2.txt")
        c = Raw(self.srv)
        c.login()
        c.cmd("MKD evil\x01name")           # control characters must not reach the log verbatim
        c.cmd("RMD evil\x01name")
        c.close()
        bad = Raw(self.srv)
        bad.cmd("USER " + USER)
        bad.cmd("PASS the-wrong-password-xyz")
        bad.close()
        f.quit()
        time.sleep(0.5)
        log = self.srv.log_text()
        self.assertIn("tinyftpd started: listening on 127.0.0.1:%d" % self.srv.port, log)
        for needle in ("connect from 127.0.0.1", USER + ": login ok", "STOR logged.txt 5 bytes ok",
                       "RETR logged.txt 5 bytes ok", "MKD logdir", "RMD logdir",
                       "RENAME logged.txt -> logged2.txt", "DELE logged2.txt",
                       USER + ": login failed (1)", "disconnected", "quit"):
            self.assertIn(needle, log)
        self.assertIn("MKD evil?name", log)
        self.assertNotIn("\x01", log)
        self.assertNotIn("the-wrong-password-xyz", log)
        self.assertNotIn(PASSWD, log)


class TestShutdown(unittest.TestCase):
    def test_sigterm_stops_server_gracefully(self):
        srv = Server()
        c = Raw(srv)
        c.login()
        srv.proc.send_signal(signal.SIGTERM)
        self.assertEqual(srv.proc.wait(5), 0)
        self.assertIn("tinyftpd stopping", srv.log_text())
        self.assertEqual(c.code("NOOP"), 200)        # established sessions are not killed
        c.close()
        srv.stop()


class TestIssueNoListenAddress(Base):
    """GitHub issue #5: segfault at startup when listen_address is not configured (also broke PASV)."""
    conf = {"listen_address": None}

    def test_default_config_works(self):
        for passive in (True, False):
            f = ftp_login(self.srv, passive)
            f.storbinary("STOR noaddr.txt", io.BytesIO(b"ok"))
            buf = io.BytesIO()
            f.retrbinary("RETR noaddr.txt", buf.write)
            self.assertEqual(buf.getvalue(), b"ok")
            f.quit()


class TestIssueLongPaths(Base):
    """GitHub issue #4 (stack overflow in MKD with a long absolute path) and #3 (names with spaces)."""

    def test_mkd_with_long_absolute_path(self):
        c = Raw(self.srv)
        c.login()
        for _ in range(5):                       # nest deeper than the old 200 byte buffers
            self.assertEqual(c.code("MKD " + "a" * 100), 257)
            self.assertEqual(c.code("CWD " + "a" * 100), 250)
        r = c.cmd("MKD " + "b" * 100)            # reply path is now well over 412 bytes
        self.assertTrue(r.startswith("257 \"/"), r[:20])
        self.assertTrue(len(r) > 600 and r.endswith('created'), len(r))
        self.assertEqual(c.code("RMD " + "b" * 100), 250)
        r = c.cmd("MKD /" + "c" * 250)           # long absolute argument
        self.assertTrue(r[:3] in ("257", "550"), r[:20])
        self.assertEqual(c.code("NOOP"), 200)
        c.close()

    def test_directories_with_spaces(self):
        f = ftp_login(self.srv)
        f.mkd("my dir")
        f.cwd("my dir")
        f.storbinary("STOR a b c.txt", io.BytesIO(b"x"))
        self.assertEqual(f.nlst(), ["a b c.txt"])
        f.cwd("..")
        self.assertIn("my dir", f.nlst())
        f.rename("my dir/a b c.txt", "my dir/d e.txt")
        f.delete("my dir/d e.txt")
        f.rmd("my dir")
        f.quit()


class TestChroot(Base):
    conf = {"chroot_local_user": "YES"}

    def test_chroot(self):
        f = ftp_login(self.srv)
        self.assertEqual(f.pwd(), "/")
        with self.assertRaises(ftplib.error_perm):
            f.cwd("/etc/../../etc")
            f.retrbinary("RETR passwd", lambda b: None)
        f.cwd("..")
        f.cwd("../../..")
        self.assertEqual(f.pwd(), "/")
        names = f.nlst()
        self.assertNotIn("etc", names)
        f.quit()


class TestLimits(Base):
    conf = {"max_per_ip": 3}

    def test_per_ip_limit_and_release(self):
        for _round in range(3):     # exercises add/drop of the hash tables repeatedly
            conns = [Raw(self.srv) for _ in range(3)]
            for c in conns:
                self.assertTrue(c.greeting.startswith("220"), c.greeting)
            extra = Raw(self.srv)
            self.assertTrue(extra.greeting.startswith("421"), extra.greeting)
            extra.close()
            for c in conns:
                c.cmd("QUIT")
                c.close()
            time.sleep(0.5)


def in_disposable_environment():
    return (os.path.exists("/.dockerenv") or os.environ.get("CI") == "true"
            or os.environ.get("TINYFTP_E2E_ALLOW") == "1")


if __name__ == "__main__":
    BIN = os.path.abspath(sys.argv[1])
    del sys.argv[1]
    if os.geteuid() != 0:
        sys.exit("must run as root")
    if not in_disposable_environment():
        sys.exit("these tests create system users and change the root password: run them in a "
                 "container (tests/run.sh) or a CI VM, or set TINYFTP_E2E_ALLOW=1 to override")
    created = setup_account()
    ok = False
    try:
        ok = unittest.main(verbosity=2, exit=False).result.wasSuccessful()
    finally:
        if created:
            subprocess.call(["userdel", "-r", USER], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    sys.exit(0 if ok else 1)
