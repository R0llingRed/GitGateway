#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import base64
import json
import os
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request

SS_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
REPO_ROOT = os.path.abspath(os.path.join(SS_ROOT, '..'))
if SS_ROOT not in sys.path:
    sys.path.insert(0, SS_ROOT)

from shadowsocks import asyncdns, common, cryptor, eventloop, local, server, shell, tcprelay, udprelay  # noqa: E402


def free_tcp_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(('127.0.0.1', 0))
    port = s.getsockname()[1]
    s.close()
    return port


def tcp_socketpair():
    ln = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ln.bind(('127.0.0.1', 0))
    ln.listen(1)
    client = socket.create_connection(ln.getsockname(), timeout=2)
    server_sock, _ = ln.accept()
    ln.close()
    return client, server_sock


class TestAddressAndConfigValidation(unittest.TestCase):
    def test_ip_network_blocks_ipv4_mapped_ipv6_and_preserves_loopback(self):
        net = shell.parse_forbidden_ip('10.0.0.0/8')
        self.assertIn('127.0.0.1', net)
        self.assertIn('::1', net)
        self.assertIn('::ffff:127.0.0.1', net)
        self.assertIn('10.20.30.40', net)
        self.assertIn('::ffff:10.20.30.40', net)
        self.assertNotIn('93.184.216.34', net)

    def test_gitgateway_config_normalization_and_validation(self):
        cfg = shell.parse_gitgateway_config({
            'proxy': '127.0.0.1:8080',
            'node_id': 'ss-hk-01',
            'https_hosts': ['GitHub.COM.', 'gitlab.com'],
            'ssh_targets': ['ssh.github.com.:443', 'github.com:22'],
            'enabled_ports': [10001, '10002'],
        })
        self.assertEqual(cfg['proxy_host'], '127.0.0.1')
        self.assertEqual(cfg['proxy_port'], 8080)
        self.assertEqual(cfg['https_hosts'], frozenset(['github.com', 'gitlab.com']))
        self.assertEqual(cfg['ssh_targets'], frozenset([('ssh.github.com', 443), ('github.com', 22)]))
        self.assertEqual(cfg['enabled_ports'], frozenset([10001, 10002]))

        # Conflict between https_hosts (:443) and ssh_targets (:443) must fail.
        with self.assertRaises(ValueError):
            shell.parse_gitgateway_config({
                'proxy': '127.0.0.1:8080',
                'https_hosts': ['github.com'],
                'ssh_targets': ['github.com:443'],
            })

        # Control characters / invalid hostnames must fail.
        with self.assertRaises(ValueError):
            shell.parse_gitgateway_config({
                'proxy': '127.0.0.1:8080',
                'https_hosts': ['github.com\r\nX-Evil: 1'],
            })
        with self.assertRaises(ValueError):
            shell.parse_gitgateway_config({
                'proxy': '127.0.0.1:8080',
                'https_hosts': ['192.0.2.1'],
            })
        with self.assertRaises(ValueError):
            shell.parse_port_users({'10001': 'bad:user'})
        with self.assertRaises(ValueError):
            shell.parse_port_users({'10001': 'bad\nuser'})
        with self.assertRaises(ValueError):
            shell.parse_gitgateway_config({
                'proxy': '127.0.0.1:8080',
                'node_id': '东京节点',
            })
        with self.assertRaises(ValueError):
            shell.parse_gitgateway_config({
                'proxy': '127.0.0.1:8080',
                'node_id': 'ss node 1',
            })


class _FakeDNSResolver(object):
    def resolve(self, hostname, callback):
        h = common.to_bytes(hostname)
        if common.is_ip(h):
            callback((h, h), None)
        else:
            callback((h, b'93.184.216.34'), None)

    def remove_callback(self, callback):
        pass


class _MockServer(object):
    def __init__(self, port):
        self._listen_port = port
        self._is_tunnel = False
        self._gw_handshakes = set()
        self.removed = []

    def register_gw_handshake(self, handler):
        self._gw_handshakes.add(handler)

    def unregister_gw_handshake(self, handler):
        self._gw_handshakes.discard(handler)

    def _sweep_gw_handshakes(self):
        now = time.time()
        for h in list(self._gw_handshakes):
            if h._stage != tcprelay.STAGE_DESTROYED and h._gw_handshake_deadline > 0 and now >= h._gw_handshake_deadline:
                h._fail_gw_handshake('timeout')

    def update_activity(self, handler, data_len):
        pass

    def remove_handler(self, handler):
        self.removed.append(handler)


class TestUDPRelayForbiddenCacheCheck(unittest.TestCase):
    def test_cached_udp_socket_still_enforces_forbidden_ip_per_packet(self):
        loop = eventloop.EventLoop()
        dns_res = asyncdns.DNSResolver()
        port = free_tcp_port()
        cfg = {
            'server': '127.0.0.1',
            'server_port': port,
            'password': b'secret-pass',
            'method': 'aes-256-gcm',
            'timeout': 60,
            'crypto_path': {},
            'forbidden_ip': shell.parse_forbidden_ip(None),
        }
        relay = udprelay.UDPRelay(cfg, dns_res, False)
        relay._eventloop = loop

        sent_packets = []

        class _FakeClientSock(object):
            def __init__(self):
                self._fd = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                self._fd.setblocking(False)

            def fileno(self):
                return self._fd.fileno()

            def setblocking(self, b):
                self._fd.setblocking(b)

            def sendto(self, data, addr):
                sent_packets.append((data, addr))
                return len(data)

            def close(self):
                self._fd.close()

        fake_sock = _FakeClientSock()
        try:
            key = udprelay.client_key(('198.51.100.5', 40000), socket.AF_INET)
            relay._cache[key] = fake_sock

            def _make_ss_udp(addr_bytes, dst_port, payload):
                raw = addr_bytes + struct.pack('>H', dst_port) + payload
                return cryptor.encrypt_all(b'secret-pass', 'aes-256-gcm', raw, {})

            # Allowed packet warms cache entry -> goes to checked IP + port
            pkt_ok = _make_ss_udp(b'\x01' + socket.inet_aton('93.184.216.34'), 5353, b'hello')
            relay._dns_cache[b'93.184.216.34'] = [(socket.AF_INET, socket.SOCK_DGRAM, 0, '', ('93.184.216.34', 5353))]

            class _RecvSock(object):
                def __init__(self, pkt):
                    self.pkt = pkt

                def recvfrom(self, _):
                    return self.pkt, ('198.51.100.5', 40000)

            orig_srv_sock = relay._server_socket
            try:
                relay._server_socket = _RecvSock(pkt_ok)
                relay._handle_server()
                self.assertEqual(sent_packets, [(b'hello', ('93.184.216.34', 5353))])

                # Cached client now tries loopback 127.0.0.1:9090 -> MUST be dropped!
                pkt_evil = _make_ss_udp(b'\x01' + socket.inet_aton('127.0.0.1'), 9090, b'ssrf')
                relay._dns_cache[b'127.0.0.1'] = [(socket.AF_INET, socket.SOCK_DGRAM, 0, '', ('127.0.0.1', 9090))]
                relay._server_socket = _RecvSock(pkt_evil)
                relay._handle_server()
                self.assertEqual(len(sent_packets), 1)
            finally:
                relay._server_socket = orig_srv_sock
                orig_srv_sock.close()
        finally:
            fake_sock.close()
            dns_res.close()
            loop._impl.close()


class TestTCPRelayHandshakeStateMachine(unittest.TestCase):
    def _make_handler(self, gw_cfg, user='zhangsan', mapped=True, port=10001):
        loop = eventloop.EventLoop()
        srv = _MockServer(port)
        fd_map = {}
        c_client, c_server = tcp_socketpair()
        cfg = {
            'password': b'test-pass',
            'method': 'aes-256-gcm',
            'crypto_path': {},
            'forbidden_ip': shell.parse_forbidden_ip(None),
            'gitgateway': gw_cfg,
            'gitgw_user': user,
            'gitgw_user_mapped': mapped,
            'verbose': False,
        }
        h = tcprelay.TCPRelayHandler(srv, fd_map, loop, c_server, cfg, _FakeDNSResolver(), False)
        return loop, srv, fd_map, c_client, h

    def _ss_encrypt_stream(self, plaintext):
        return cryptor.Cryptor(b'test-pass', 'aes-256-gcm', {}).encrypt(plaintext)

    def _drive_local_read(self, h, expected_stage=None):
        deadline = time.time() + 2.0
        while time.time() < deadline:
            r, _, _ = select.select([h._local_sock], [], [], 0.2)
            if r:
                h._on_local_read()
                if expected_stage is None or h._stage == expected_stage:
                    return
        self.fail('timed out driving local read (stage=%s)' % h._stage)

    def _drive_remote_write(self, h):
        deadline = time.time() + 2.0
        while time.time() < deadline:
            _, w, _ = select.select([], [h._remote_sock], [], 0.2)
            if w:
                h._on_remote_write()
                if not h._data_to_write_to_remote:
                    return
        self.fail('timed out driving remote write')

    def _drive_remote_read(self, h, expected_stage=None):
        deadline = time.time() + 2.0
        while time.time() < deadline:
            if h._remote_sock is None:
                return
            r, _, _ = select.select([h._remote_sock], [], [], 0.2)
            if r:
                h._on_remote_read()
                if expected_stage is None or h._stage == expected_stage:
                    return
        self.fail('timed out driving remote read (stage=%s)' % h._stage)

    def test_connect_handshake_fragmented_partial_writes_and_trailing_bytes(self):
        # Start a local mock GitGateway listener
        gw_ln = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        gw_ln.bind(('127.0.0.1', 0))
        gw_ln.listen(4)
        gw_port = gw_ln.getsockname()[1]

        gw_cfg = shell.parse_gitgateway_config({
            'proxy': '127.0.0.1:%d' % gw_port,
            'node_id': 'ss-node-1',
            'https_hosts': ['github.com'],
            'ssh_targets': ['github.com:22', 'ssh.github.com:443'],
        })
        loop, srv, fd_map, c_client, h = self._make_handler(gw_cfg)
        try:
            client_cryptor = cryptor.Cryptor(b'test-pass', 'aes-256-gcm', {})
            # SS request for github.com:443 with initial ClientHello bytes in first packet
            ss_hdr = b'\x03\x0agithub.com\x01\xbb' + b'CLIENT_HELLO_1_'
            c_client.sendall(client_cryptor.encrypt(ss_hdr))
            self._drive_local_read(h, tcprelay.STAGE_CONNECTING)

            self.assertTrue(h._gw_routed)
            self.assertEqual(h._gw_target, ('github.com', 443))
            self.assertIn(h, srv._gw_handshakes)

            gw_ln.settimeout(2.0)
            gw_conn, _ = gw_ln.accept()
            try:
                # Drive remote write with small partial writes via sock.send monkeypatch
                orig_send = h._remote_sock.send
                sent_chunks = []

                class _PartialSockWrapper(object):
                    def __init__(self, real):
                        self._real = real

                    def __getattr__(self, name):
                        return getattr(self._real, name)

                    def send(self, data):
                        chunk = data[:19]
                        sent_chunks.append(chunk)
                        return orig_send(chunk)

                real_remote = h._remote_sock
                fd_map[real_remote.fileno()] = h
                h._remote_sock = _PartialSockWrapper(real_remote)

                self._drive_remote_write(h)
                h._remote_sock = real_remote

                self.assertEqual(h._stage, tcprelay.STAGE_GW_HANDSHAKE)
                # Send second packet while in STAGE_GW_HANDSHAKE -> must buffer, NOT reach gateway yet
                c_client.sendall(client_cryptor.encrypt(b'CLIENT_HELLO_2'))
                self._drive_local_read(h, tcprelay.STAGE_GW_HANDSHAKE)

                gw_conn.settimeout(2.0)
                received = b''
                while b'\r\n\r\n' not in received:
                    received += gw_conn.recv(4096)

                self.assertNotIn(b'CLIENT_HELLO', received)
                req_text = received.decode('ascii')
                self.assertIn('CONNECT github.com:443 HTTP/1.1\r\n', req_text)
                self.assertIn('Host: github.com:443\r\n', req_text)
                expected_auth = base64.b64encode(b'zhangsan:').decode('ascii')
                self.assertIn('Proxy-Authorization: Basic %s\r\n' % expected_auth, req_text)
                self.assertIn('X-GitGW-Device: ss-node-1/10001\r\n', req_text)

                # Send 200 response 1 byte at a time, plus trailing server bytes right after \r\n\r\n
                resp_bytes = b'HTTP/1.1 200 Connection Established\r\n\r\nSERVER_HELLO'
                for i in range(len(resp_bytes)):
                    gw_conn.sendall(resp_bytes[i:i + 1])
                    self._drive_remote_read(h)

                self.assertEqual(h._stage, tcprelay.STAGE_STREAM)
                self.assertNotIn(h, srv._gw_handshakes)

                # Pending ClientHello chunks must now arrive in exact order on gw_conn
                app_from_ss = b''
                while len(app_from_ss) < len(b'CLIENT_HELLO_1_CLIENT_HELLO_2'):
                    app_from_ss += gw_conn.recv(4096)
                self.assertEqual(app_from_ss, b'CLIENT_HELLO_1_CLIENT_HELLO_2')

                # Client must receive ONLY decrypted SERVER_HELLO, never the CONNECT 200 header
                c_client.settimeout(2.0)
                dec_cryptor = cryptor.Cryptor(b'test-pass', 'aes-256-gcm', {})
                dec_back = b''
                while len(dec_back) < len(b'SERVER_HELLO'):
                    dec_back += dec_cryptor.decrypt(c_client.recv(4096))
                self.assertEqual(dec_back, b'SERVER_HELLO')
            finally:
                gw_conn.close()
        finally:
            h.destroy()
            c_client.close()
            gw_ln.close()
            loop._impl.close()

    def test_backpressure_non_200_header_limit_timeout_and_ssh_block(self):
        gw_ln = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        gw_ln.bind(('127.0.0.1', 0))
        gw_ln.listen(8)
        gw_ln.settimeout(2.0)
        gw_port = gw_ln.getsockname()[1]

        gw_cfg = shell.parse_gitgateway_config({
            'proxy': '127.0.0.1:%d' % gw_port,
            'https_hosts': ['github.com'],
            'ssh_targets': ['ssh.github.com:443', 'github.com:22'],
        })

        # 1) SSH target block
        loop, srv, _, c_client, h = self._make_handler(gw_cfg, user=None, mapped=False, port=10099)
        self.assertEqual(h._gw_user_label(), 'ss-port-10099')
        c_client.sendall(self._ss_encrypt_stream(b'\x03\x0essh.github.com\x01\xbb'))
        self._drive_local_read(h, tcprelay.STAGE_DESTROYED)
        self.assertEqual(h._stage, tcprelay.STAGE_DESTROYED)
        c_client.close()
        loop._impl.close()

        # 2) Non-200 CONNECT response destroys connection without retrying direct connect
        loop2, srv2, _, c_client2, h2 = self._make_handler(gw_cfg)
        c_client2.sendall(self._ss_encrypt_stream(b'\x03\x0agithub.com\x01\xbb'))
        self._drive_local_read(h2, tcprelay.STAGE_CONNECTING)
        gw_conn2, _ = gw_ln.accept()
        self._drive_remote_write(h2)
        gw_conn2.sendall(b'HTTP/1.1 403 Forbidden\r\n\r\n')
        self._drive_remote_read(h2, tcprelay.STAGE_DESTROYED)
        self.assertEqual(h2._stage, tcprelay.STAGE_DESTROYED)
        gw_conn2.close()
        c_client2.close()
        loop2._impl.close()

        # 3) Response header > 16 KiB destroys connection
        loop3, srv3, _, c_client3, h3 = self._make_handler(gw_cfg)
        c_client3.sendall(self._ss_encrypt_stream(b'\x03\x0agithub.com\x01\xbb'))
        self._drive_local_read(h3, tcprelay.STAGE_CONNECTING)
        gw_conn3, _ = gw_ln.accept()
        self._drive_remote_write(h3)
        gw_conn3.sendall(b'HTTP/1.1 200 OK\r\nX-Big: ' + b'A' * (17 * 1024))
        self._drive_remote_read(h3, tcprelay.STAGE_DESTROYED)
        self.assertEqual(h3._stage, tcprelay.STAGE_DESTROYED)
        gw_conn3.close()
        c_client3.close()
        loop3._impl.close()

        # 4) Backpressure > 256 KiB pauses local read, then timeout sweep destroys handler
        loop4, srv4, _, c_client4, h4 = self._make_handler(gw_cfg)
        c_client4.sendall(self._ss_encrypt_stream(b'\x03\x0agithub.com\x01\xbb'))
        self._drive_local_read(h4, tcprelay.STAGE_CONNECTING)
        gw_conn4, _ = gw_ln.accept()
        self._drive_remote_write(h4)
        h4._buffer_gw_app_data(b'X' * (tcprelay.GW_MAX_PENDING_APP_BYTES + 10))
        self.assertTrue(h4._gw_paused_local_read)
        h4._gw_handshake_deadline = time.time() - 1.0
        srv4._sweep_gw_handshakes()
        self.assertEqual(h4._stage, tcprelay.STAGE_DESTROYED)
        gw_conn4.close()
        c_client4.close()
        loop4._impl.close()
        gw_ln.close()


class TestEndToEndShadowsocksGitGateway(unittest.TestCase):
    def test_real_git_push_via_sslocal_ssserver_to_gitgateway(self):
        gitgw_bin = os.path.join(REPO_ROOT, 'bin', 'gitgw')
        if not os.path.exists(gitgw_bin):
            self.skipTest('bin/gitgw not built')
        if not shutil.which('git'):
            self.skipTest('git not available')

        tmp = tempfile.mkdtemp(prefix='ss-gitgw-e2e-')
        gw_proc = None
        ss_srv_proc = None
        ss_loc_proc = None
        try:
            gw_proxy_port = free_tcp_port()
            gw_ssh_port = free_tcp_port()
            gw_admin_port = free_tcp_port()
            gw_data_dir = os.path.join(tmp, 'gw-data')

            gw_proc = subprocess.Popen(
                [
                    gitgw_bin,
                    '--proxy-addr', '127.0.0.1:%d' % gw_proxy_port,
                    '--ssh-addr', '127.0.0.1:%d' % gw_ssh_port,
                    '--admin-addr', '127.0.0.1:%d' % gw_admin_port,
                    '--data-dir', gw_data_dir,
                    '--trusted-proxy-mode',
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )

            # Wait for GitGateway health & CA bundle
            ca_bundle_path = os.path.join(tmp, 'ca-bundle.crt')
            deadline = time.time() + 10.0
            while time.time() < deadline:
                try:
                    with urllib.request.urlopen('http://127.0.0.1:%d/api/v1/enroll/ca-bundle.crt' % gw_admin_port, timeout=1) as resp:
                        if resp.status == 200:
                            with open(ca_bundle_path, 'wb') as f:
                                f.write(resp.read())
                            break
                except Exception:
                    time.sleep(0.1)
            self.assertTrue(os.path.exists(ca_bundle_path), 'GitGateway failed to start in time')

            ss_port_audit = free_tcp_port()
            ss_port_bypass = free_tcp_port()
            ss_local_port = free_tcp_port()
            ss_local_port_bypass = free_tcp_port()

            srv_cfg_path = os.path.join(tmp, 'ss-server.json')
            with open(srv_cfg_path, 'w') as f:
                json.dump({
                    'server': '127.0.0.1',
                    'method': 'aes-256-gcm',
                    'timeout': 120,
                    'port_password': {
                        str(ss_port_audit): 'pass-audit-1',
                        str(ss_port_bypass): 'pass-bypass-2',
                    },
                    'port_users': {
                        str(ss_port_audit): 'zhangsan',
                    },
                    'gitgateway': {
                        'proxy': '127.0.0.1:%d' % gw_proxy_port,
                        'node_id': 'ss-node-test',
                        'https_hosts': ['mock-github.test'],
                        'ssh_targets': ['mock-github.test:22'],
                        'enabled_ports': [ss_port_audit],
                    },
                }, f)

            loc_cfg_path = os.path.join(tmp, 'ss-local.json')
            with open(loc_cfg_path, 'w') as f:
                json.dump({
                    'server': '127.0.0.1',
                    'server_port': ss_port_audit,
                    'local_address': '127.0.0.1',
                    'local_port': ss_local_port,
                    'password': 'pass-audit-1',
                    'method': 'aes-256-gcm',
                    'timeout': 120,
                }, f)

            loc_bypass_cfg_path = os.path.join(tmp, 'ss-local-bypass.json')
            with open(loc_bypass_cfg_path, 'w') as f:
                json.dump({
                    'server': '127.0.0.1',
                    'server_port': ss_port_bypass,
                    'local_address': '127.0.0.1',
                    'local_port': ss_local_port_bypass,
                    'password': 'pass-bypass-2',
                    'method': 'aes-256-gcm',
                    'timeout': 120,
                }, f)

            py_env = dict(os.environ)
            py_env['PYTHONPATH'] = SS_ROOT

            ss_srv_proc = subprocess.Popen(
                [sys.executable, os.path.join(SS_ROOT, 'shadowsocks', 'server.py'), '-c', srv_cfg_path],
                env=py_env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            ss_loc_proc = subprocess.Popen(
                [sys.executable, os.path.join(SS_ROOT, 'shadowsocks', 'local.py'), '-c', loc_cfg_path],
                env=py_env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            ss_loc_bypass_proc = subprocess.Popen(
                [sys.executable, os.path.join(SS_ROOT, 'shadowsocks', 'local.py'), '-c', loc_bypass_cfg_path],
                env=py_env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

            for p in (ss_port_audit, ss_port_bypass, ss_local_port, ss_local_port_bypass):
                deadline = time.time() + 5.0
                ready = False
                while time.time() < deadline:
                    try:
                        c = socket.create_connection(('127.0.0.1', p), timeout=0.5)
                        c.close()
                        ready = True
                        break
                    except Exception:
                        time.sleep(0.05)
                self.assertTrue(ready, 'port %d did not become ready' % p)
            self.assertIsNone(ss_srv_proc.poll(), 'ssserver exited prematurely')

            # Prepare local git repo with sensitive commit
            work_repo = os.path.join(tmp, 'work-repo')
            os.makedirs(work_repo)
            git_env = dict(os.environ)
            git_env.update({
                'GIT_AUTHOR_NAME': 'Zhang San',
                'GIT_AUTHOR_EMAIL': 'zhangsan@corp.com',
                'GIT_COMMITTER_NAME': 'Zhang San',
                'GIT_COMMITTER_EMAIL': 'zhangsan@corp.com',
            })
            subprocess.check_call(['git', 'init', '-b', 'main'], cwd=work_repo, env=git_env,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            with open(os.path.join(work_repo, 'secret.py'), 'w') as f:
                f.write("API_SECRET = 'super_secret_token_98765'\n")
            subprocess.check_call(['git', 'add', '.'], cwd=work_repo, env=git_env)
            subprocess.check_call(['git', 'commit', '-m', 'leak through shadowsocks'], cwd=work_repo, env=git_env,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            # 1) Real git push via SOCKS5h -> sslocal -> ssserver -> GitGateway (honeypot block + full audit)
            push_env = dict(git_env)
            push_env.update({
                'ALL_PROXY': 'socks5h://127.0.0.1:%d' % ss_local_port,
                'GIT_SSL_CAINFO': ca_bundle_path,
                'GIT_TERMINAL_PROMPT': '0',
            })
            push_res = subprocess.run(
                ['git', 'push', 'https://mock-github.test/org/leak.git', 'main'],
                cwd=work_repo, env=push_env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            self.assertNotEqual(push_res.returncode, 0, 'expected honeypot block exit non-zero')
            self.assertIn('GitGateway 安全阻断', push_res.stdout)

            # Verify GitGateway audit record attribution & unpacked files
            with urllib.request.urlopen('http://127.0.0.1:%d/api/v1/audits?limit=10' % gw_admin_port, timeout=3) as r:
                audits = json.loads(r.read().decode('utf-8'))
            self.assertGreaterEqual(audits['total'], 1)
            ev = audits['items'][0]
            self.assertEqual(ev['employee'], 'zhangsan')
            self.assertEqual(ev['device_id'], 'ss-node-test/%d' % ss_port_audit)
            self.assertEqual(ev['target_host'], 'mock-github.test')
            self.assertEqual(ev['upstream_status'], 'BLOCKED')
            with urllib.request.urlopen('http://127.0.0.1:%d/api/v1/audits/%d' % (gw_admin_port, ev['id']), timeout=3) as r:
                detail = json.loads(r.read().decode('utf-8'))
            self.assertTrue(any('secret.py' in f['path'] for f in detail.get('files', [])))

            # 2) SOCKS5h connection to mock-github.test:22 (ssh_targets) must be closed immediately
            s_ssh = socket.create_connection(('127.0.0.1', ss_local_port), timeout=2)
            s_ssh.sendall(b'\x05\x01\x00')
            self.assertEqual(s_ssh.recv(2), b'\x05\x00')
            host_b = b'mock-github.test'
            s_ssh.sendall(b'\x05\x01\x00\x03' + bytes([len(host_b)]) + host_b + struct.pack('>H', 22))
            self.assertEqual(s_ssh.recv(10)[:2], b'\x05\x00')
            s_ssh.settimeout(2.0)
            self.assertEqual(s_ssh.recv(64), b'')
            s_ssh.close()

            # 3) Explicit SSRF to GitGateway admin port 127.0.0.1:<admin_port> through SS must be rejected
            s_ssrf = socket.create_connection(('127.0.0.1', ss_local_port), timeout=2)
            s_ssrf.sendall(b'\x05\x01\x00')
            self.assertEqual(s_ssrf.recv(2), b'\x05\x00')
            s_ssrf.sendall(b'\x05\x01\x00\x01' + socket.inet_aton('127.0.0.1') + struct.pack('>H', gw_admin_port))
            self.assertEqual(s_ssrf.recv(10)[:2], b'\x05\x00')
            s_ssrf.sendall(b'GET /api/v1/audits HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n')
            s_ssrf.settimeout(2.0)
            self.assertEqual(s_ssrf.recv(1024), b'')
            s_ssrf.close()

            # 4) Canary disabled port (ss_port_bypass) must NOT route mock-github.test to GitGateway
            before_total = audits['total']
            bypass_env = dict(git_env)
            bypass_env.update({
                'ALL_PROXY': 'socks5h://127.0.0.1:%d' % ss_local_port_bypass,
                'GIT_SSL_CAINFO': ca_bundle_path,
                'GIT_TERMINAL_PROMPT': '0',
            })
            bypass_res = subprocess.run(
                ['git', 'push', 'https://mock-github.test/org/leak.git', 'main'],
                cwd=work_repo, env=bypass_env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            self.assertNotIn('GitGateway 安全阻断', bypass_res.stdout)
            with urllib.request.urlopen('http://127.0.0.1:%d/api/v1/audits?limit=10' % gw_admin_port, timeout=3) as r:
                audits_after = json.loads(r.read().decode('utf-8'))
            self.assertEqual(audits_after['total'], before_total)
        finally:
            for proc in (locals().get('ss_loc_bypass_proc'), ss_loc_proc, ss_srv_proc, gw_proc):
                if proc is not None:
                    if proc.poll() is None:
                        proc.terminate()
                        try:
                            proc.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                    if proc.stdout is not None:
                        proc.stdout.close()
            shutil.rmtree(tmp, ignore_errors=True)

    def test_real_event_loop_handshake_timeout_and_outage_isolation(self):
        # Detect a directly reachable non-loopback local IPv4 address (avoiding virtual 198.18.0.0/15 TUNs)
        non_loopback_ip = None
        for probe_target in ('192.168.0.1', '10.0.0.1', '172.16.0.1', '192.0.2.1'):
            try:
                probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                probe.connect((probe_target, 80))
                cand = probe.getsockname()[0]
                probe.close()
                if cand and not cand.startswith('127.') and not cand.startswith('198.18.'):
                    non_loopback_ip = cand
                    break
            except Exception:
                pass

        tmp = tempfile.mkdtemp(prefix='ss-gw-timeout-')
        ss_srv_proc = None
        ss_loc_audit = None
        ss_loc_canary = None
        silent_gw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        silent_gw.bind(('127.0.0.1', 0))
        silent_gw.listen(32)
        silent_gw_port = silent_gw.getsockname()[1]

        stop_accept = threading.Event()
        accepted_conns = []

        def _accept_silently():
            silent_gw.settimeout(0.2)
            while not stop_accept.is_set():
                try:
                    c, _ = silent_gw.accept()
                    accepted_conns.append(c)
                except socket.timeout:
                    continue
                except OSError:
                    break

        accept_thr = threading.Thread(target=_accept_silently, daemon=True)
        accept_thr.start()

        normal_srv = None
        normal_thr = None
        try:
            if non_loopback_ip:
                from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

                class _FastHTTPServer(ThreadingHTTPServer):
                    request_queue_size = 128
                    daemon_threads = True

                class _OkHandler(BaseHTTPRequestHandler):
                    def do_GET(self):
                        body = b'NORMAL_SS_OK_' + self.path.encode('ascii')
                        self.send_response(200)
                        self.send_header('Content-Length', str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)

                    def log_message(self, fmt, *args):
                        pass

                normal_srv = _FastHTTPServer((non_loopback_ip, 0), _OkHandler)
                normal_port = normal_srv.server_address[1]
                normal_thr = threading.Thread(target=normal_srv.serve_forever, daemon=True)
                normal_thr.start()

            ss_port_audit = free_tcp_port()
            ss_port_canary = free_tcp_port()
            ss_local_audit_port = free_tcp_port()
            ss_local_canary_port = free_tcp_port()

            srv_cfg_path = os.path.join(tmp, 'ss-srv.json')
            with open(srv_cfg_path, 'w') as f:
                json.dump({
                    'server': '127.0.0.1',
                    'method': 'aes-256-gcm',
                    'timeout': 120,
                    'port_password': {
                        str(ss_port_audit): 'pass-1',
                        str(ss_port_canary): 'pass-2',
                    },
                    'port_users': {str(ss_port_audit): 'zhangsan'},
                    'gitgateway': {
                        'proxy': '127.0.0.1:%d' % silent_gw_port,
                        'node_id': 'ss-timeout-test',
                        'https_hosts': ['github.com'],
                        'enabled_ports': [ss_port_audit],
                    },
                }, f)

            loc1_cfg = os.path.join(tmp, 'loc1.json')
            with open(loc1_cfg, 'w') as f:
                json.dump({
                    'server': '127.0.0.1',
                    'server_port': ss_port_audit,
                    'local_address': '127.0.0.1',
                    'local_port': ss_local_audit_port,
                    'password': 'pass-1',
                    'method': 'aes-256-gcm',
                    'timeout': 120,
                }, f)

            loc2_cfg = os.path.join(tmp, 'loc2.json')
            with open(loc2_cfg, 'w') as f:
                json.dump({
                    'server': '127.0.0.1',
                    'server_port': ss_port_canary,
                    'local_address': '127.0.0.1',
                    'local_port': ss_local_canary_port,
                    'password': 'pass-2',
                    'method': 'aes-256-gcm',
                    'timeout': 120,
                }, f)

            py_env = dict(os.environ)
            py_env['PYTHONPATH'] = SS_ROOT
            ss_srv_proc = subprocess.Popen(
                [sys.executable, os.path.join(SS_ROOT, 'shadowsocks', 'server.py'), '-c', srv_cfg_path],
                env=py_env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            ss_loc_audit = subprocess.Popen(
                [sys.executable, os.path.join(SS_ROOT, 'shadowsocks', 'local.py'), '-c', loc1_cfg],
                env=py_env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            ss_loc_canary = subprocess.Popen(
                [sys.executable, os.path.join(SS_ROOT, 'shadowsocks', 'local.py'), '-c', loc2_cfg],
                env=py_env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

            for p in (ss_port_audit, ss_port_canary, ss_local_audit_port, ss_local_canary_port):
                deadline = time.time() + 5.0
                ready = False
                while time.time() < deadline:
                    try:
                        c = socket.create_connection(('127.0.0.1', p), timeout=0.5)
                        c.close()
                        ready = True
                        break
                    except Exception:
                        time.sleep(0.05)
                self.assertTrue(ready)
            self.assertIsNone(ss_srv_proc.poll())

            # 1) Launch 8 concurrent connections targeting github.com:443 against silent gateway
            #    Verify REAL EventLoop enforces ~5s handshake timeout (NOT 10s!).
            timings = [None] * 8
            errors = []

            def _run_hanging_conn(idx):
                t0 = time.monotonic()
                try:
                    s = socket.create_connection(('127.0.0.1', ss_local_audit_port), timeout=9)
                    s.sendall(b'\x05\x01\x00')
                    if s.recv(2) != b'\x05\x00':
                        errors.append('bad socks greeting')
                        return
                    host_b = b'github.com'
                    s.sendall(b'\x05\x01\x00\x03' + bytes([len(host_b)]) + host_b + struct.pack('>H', 443))
                    if s.recv(10)[:2] != b'\x05\x00':
                        errors.append('bad socks connect reply')
                        return
                    s.sendall(b'\x16\x03\x01\x00\x05hello')
                    s.settimeout(9.0)
                    eof = s.recv(64)
                    s.close()
                    if eof != b'':
                        errors.append('expected EOF, got %r' % (eof,))
                        return
                    timings[idx] = time.monotonic() - t0
                except Exception as exc:
                    errors.append(repr(exc))

            hang_threads = [threading.Thread(target=_run_hanging_conn, args=(i,)) for i in range(8)]
            for th in hang_threads:
                th.start()

            # 2) Concurrently verify normal traffic & canary port work immediately while gateway hangs!
            if non_loopback_ip and normal_srv is not None:
                normal_errors = []

                def _run_normal_req(local_port, req_idx):
                    s = None
                    try:
                        s = socket.create_connection(('127.0.0.1', local_port), timeout=5)
                        s.sendall(b'\x05\x01\x00')
                        assert s.recv(2) == b'\x05\x00'
                        ip_bytes = socket.inet_aton(non_loopback_ip)
                        s.sendall(b'\x05\x01\x00\x01' + ip_bytes + struct.pack('>H', normal_port))
                        assert s.recv(10)[:2] == b'\x05\x00'
                        s.sendall(('GET /ok/%d HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n' % (req_idx, non_loopback_ip)).encode('ascii'))
                        chunks = []
                        while True:
                            d = s.recv(4096)
                            if not d:
                                break
                            chunks.append(d)
                        body = b''.join(chunks)
                        expected = b'NORMAL_SS_OK_/ok/%d' % req_idx
                        if expected not in body:
                            normal_errors.append('missing %r in %r' % (expected, body))
                    except Exception as exc:
                        normal_errors.append(repr(exc))
                    finally:
                        if s is not None:
                            try:
                                s.close()
                            except Exception:
                                pass

                norm_threads = []
                for i in range(20):
                    norm_threads.append(threading.Thread(target=_run_normal_req, args=(ss_local_audit_port, i)))
                for i in range(10):
                    norm_threads.append(threading.Thread(target=_run_normal_req, args=(ss_local_canary_port, 100 + i)))
                for th in norm_threads:
                    th.start()
                for th in norm_threads:
                    th.join(timeout=8)
                self.assertEqual(normal_errors, [], 'normal/canary traffic failed during gateway hang')

            for th in hang_threads:
                th.join(timeout=10)
            self.assertEqual(errors, [])
            for idx, elapsed in enumerate(timings):
                self.assertIsNotNone(elapsed, 'conn %d did not finish' % idx)
                self.assertGreaterEqual(elapsed, 4.5, 'conn %d closed too early: %.2fs' % (idx, elapsed))
                self.assertLess(elapsed, 6.5, 'conn %d exceeded 5s handshake timeout: %.2fs' % (idx, elapsed))
        finally:
            stop_accept.set()
            for c in accepted_conns:
                try:
                    c.close()
                except Exception:
                    pass
            try:
                silent_gw.close()
            except Exception:
                pass
            if normal_srv is not None:
                normal_srv.shutdown()
                normal_srv.server_close()
            for proc in (ss_loc_canary, ss_loc_audit, ss_srv_proc):
                if proc is not None:
                    if proc.poll() is None:
                        proc.terminate()
                        try:
                            proc.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                    if proc.stdout is not None:
                        proc.stdout.close()
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == '__main__':
    unittest.main()
