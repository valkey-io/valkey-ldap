import time
from unittest import TestCase
import docker
import valkey


# Upper bound for any wait on a server or container in these tests. A crashed
# server must fail the test, not hang the run.
WAIT_TIMEOUT = 60


def wait_until(condition, what, timeout=WAIT_TIMEOUT, interval=0.5):
    """Calls condition() until it returns a value other than None or False.

    Returns that value, or raises TimeoutError naming `what` after `timeout`
    seconds. Exceptions raised by condition() are retried until the deadline
    and the last one is chained to the TimeoutError.
    """
    deadline = time.monotonic() + timeout
    last_error = None
    while True:
        try:
            result = condition()
            if result is not None and result is not False:
                return result
        except Exception as ex:
            last_error = ex
        if time.monotonic() >= deadline:
            raise TimeoutError(f"timed out after {timeout}s waiting for {what}") from last_error
        time.sleep(interval)


class DockerServices:

    def __init__(self):
        self.client = docker.from_env()

    def assert_all_services_running(self):
        for ct in self.client.containers.list():
            assert ct.status == "running"

    def _find_container(self, name: str):
        for ct in self.client.containers.list():
            if ct.name == name:
                return ct
        return None

    def stop_service(self, name: str):
        ct = self._find_container(name)
        if ct is None:
            raise RuntimeError(f"Container '{name}' is not running")
        ct.kill()
        return ct

    def restart_service(self, serv):
        serv.restart()

    def exec_in(self, name: str, cmd: str):
        ct = self._find_container(name)
        if ct is None:
            raise RuntimeError(f"Container '{name}' not found")
        result = ct.exec_run(["bash", "-c", cmd], user="root")
        return result.exit_code, result.output

    def wait_for_port(self, name: str, port: int, timeout: float = WAIT_TIMEOUT):
        def port_open():
            code, _ = self.exec_in(name, f"bash -c 'echo > /dev/tcp/localhost/{port}' 2>/dev/null")
            return code == 0

        wait_until(port_open, f"port {port} in container '{name}'", timeout=timeout)


DOCKER_SERVICES = DockerServices()


class LdapTestCase(TestCase):
    def setUp(self):
        vk = valkey.Valkey(host="localhost", port=6379, db=0)

        # LDAP server location
        vk.execute_command("CONFIG", "SET", "ldap.servers", "ldap://ldap ldap://ldap-2")

        # TLS configuration
        vk.execute_command(
            "CONFIG", "SET", "ldap.tls_ca_cert_path", "/valkey-ldap/valkey-ldap-ca.crt"
        )
        vk.execute_command(
            "CONFIG", "SET", "ldap.tls_cert_path", "/valkey-ldap/valkey-ldap-client.crt"
        )
        vk.execute_command(
            "CONFIG", "SET", "ldap.tls_key_path", "/valkey-ldap/valkey-ldap-client.key"
        )
        vk.execute_command("CONFIG", "SET", "ldap.use_starttls", "no")
        vk.execute_command("CONFIG", "SET", "ldap.return_auth_errors", "no")

        # Add users in Valkey
        vk.execute_command("ACL", "SETUSER", "user1", "ON", ">pass", "allcommands")
        vk.execute_command("ACL", "SETUSER", "u2", "ON", ">pass", "allcommands")

        self.vk = vk

    def tearDown(self):
        assert self.vk is not None, "Valkey instance should not be None"
        self.vk.close()
        self.vk = None


def parse_valkey_info_section(section: str) -> dict:
    result = {}
    lines = section.split("\n")
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            key, value = line.split("=", 1)
            result[key.strip()] = value.strip()
        else:
            dict_key, dict_values = line.split(":", 1)
            nested_dict = {}
            for key_value_pair in dict_values.split(","):
                key, value = key_value_pair.strip().split("=", 1)
                nested_dict[key.strip()] = value.strip()
            result[dict_key.strip()] = nested_dict
    return result
