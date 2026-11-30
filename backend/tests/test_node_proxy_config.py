from types import SimpleNamespace
from unittest.mock import patch

from app.node_management import apply_node_docker_proxy


def test_staged_proxy_configuration_contains_real_newlines():
    node = SimpleNamespace(id="node", host="10.0.0.2", public_address="", docker_proxy_status=None, docker_proxy_error=None)
    config = SimpleNamespace(enabled=True, proxy_password_encrypted=None, http_proxy="http://proxy:8080", https_proxy="", proxy_username="", no_proxy="registry")
    commands = []

    class FakeSSH:
        def __init__(self, node): pass
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def run(self, command, timeout):
            commands.append(command)
            return 0, ""

    with patch("app.node_management.get_proxy_config", return_value=config), patch("app.node_management.platform_gateway_node", return_value=None), patch("app.node_management.SSHNode", FakeSSH):
        apply_node_docker_proxy(node, object(), True, restart=False)

    assert "[Service]\nEnvironment=" in commands[0]
    assert '"\nEnvironment="HTTPS_PROXY=' in commands[0]
    assert node.docker_proxy_status == "pending"
