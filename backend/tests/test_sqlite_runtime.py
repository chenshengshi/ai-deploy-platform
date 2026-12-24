import pytest

from app.deployment.sqlite_runtime import choose_sqlite_volume, prepare_generated_sqlite_runtime


def test_generated_sqlite_runtime_uses_compatible_image_and_container_listener(tmp_path):
    dockerfile = tmp_path / ".yunzhou.ai.Dockerfile"
    dockerfile.write_text('FROM node:24-alpine\nENV APP_DATA=/data\nVOLUME ["/data"]\n')
    source = tmp_path / "server.mjs"
    source.write_text("""import { DatabaseSync } from 'node:sqlite';
const HOST = '127.0.0.1';
const DATA_DIR = process.env.APP_DATA || '/tmp';
const DB_PATH = path.join(DATA_DIR, 'roleplay.sqlite');
server.listen(PORT, HOST, () => {});
""")
    assert prepare_generated_sqlite_runtime(str(tmp_path), dockerfile.name) == ("/data", "roleplay.sqlite")
    assert "FROM node:24-bookworm-slim" in dockerfile.read_text()
    assert "0.0.0.0" in source.read_text()


def test_reuse_existing_sqlite_volume_and_refuse_unknown_old_data():
    volume, reused = choose_sqlite_volume("abcd-1234", "/data", {
        "mounts": [{"Destination": "/data", "Type": "volume", "Name": "existing-db", "RW": True}],
    })
    assert (volume, reused) == ("existing-db", True)
    with pytest.raises(RuntimeError, match="旧版本没有可复用的数据卷"):
        choose_sqlite_volume("abcd-1234", "/data", {"mounts": [], "static_nginx": False})
    assert choose_sqlite_volume("abcd-1234", "/data", {"mounts": [], "static_nginx": True}) == (
        "yunzhou-sqlite-abcd1234", False,
    )
