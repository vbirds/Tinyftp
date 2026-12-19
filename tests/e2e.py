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
    if subprocess.call(["id", USER], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) != 0:
        subprocess.check_call(["useradd", "-m", "-s", "/bin/bash", USER])
    subprocess.check_call("echo '%s:%s' | chpasswd" % (USER, PASSWD), shell=True)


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
        while len(line) >= 4 and line[3] == "-":     # multi-line reply
            line = self.f.readline().decode("latin1").rstrip("\r\n")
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


if __name__ == "__main__":
    BIN = os.path.abspath(sys.argv[1])
    del sys.argv[1]
    if os.geteuid() != 0:
        sys.exit("must run as root")
    setup_account()
    unittest.main(verbosity=2)
