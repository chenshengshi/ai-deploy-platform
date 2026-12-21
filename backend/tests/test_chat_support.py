import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import httpx

from app.chat.diagnostics import (
    continues_blank_frontend_diagnosis,
    deployment_from_message_url,
    diagnose_blank_frontend,
)
from app.chat.external_services import extract_external_mysql_config
from app.chat.responses import format_failure_diagnosis


class ChatSupportTests(unittest.TestCase):
    def test_public_url_resolves_accessible_deployment(self):
        allowed = SimpleNamespace(
            access_url="http://36.250.234.182:30005/",
            project_id="project-1",
        )
        db = MagicMock()
        db.scalars.return_value.all.return_value = [allowed]

        result = deployment_from_message_url(
            db,
            "请检查 http://36.250.234.182:30005/ 为什么空白",
            lambda project_id: project_id == "project-1",
        )

        self.assertIs(result, allowed)

    def test_git_error_url_with_trailing_quote_does_not_break_chat(self):
        db = MagicMock()
        db.scalars.return_value.all.return_value = []

        result = deployment_from_message_url(
            db,
            "fatal: could not read Username for 'http://125.77.188.134:8088': No such device or address",
            lambda _project_id: True,
        )

        self.assertIsNone(result)

    def test_blank_frontend_detects_html_returned_for_javascript(self):
        def response(url, content_type, text=""):
            return httpx.Response(200, headers={"content-type": content_type}, text=text, request=httpx.Request("GET", url))

        def fake_get(_client, url):
            if url.endswith("/merp/assets/app.js"):
                return response(url, "text/html", "<html>fallback</html>")
            if url.endswith("/assets/app.js"):
                return response(url, "application/javascript", "console.log('ok')")
            return response(url, "text/html", '<script src="/merp/assets/app.js"></script>')

        with patch.object(httpx.Client, "get", fake_get):
            diagnosis = diagnose_blank_frontend("http://example.test:30005")

        self.assertEqual(diagnosis["kind"], "frontend_public_base_mismatch")
        self.assertEqual(diagnosis["prefix"], "/merp")
        self.assertEqual(diagnosis["evidence"][0]["working_path"], "/assets/app.js")

    def test_blank_frontend_detects_vite_source_copied_to_static_server(self):
        def response(url, content_type, text=""):
            return httpx.Response(200, headers={"content-type": content_type}, text=text, request=httpx.Request("GET", url))

        def fake_get(_client, url):
            if url.endswith("/src/main.tsx"):
                return response(url, "application/octet-stream", "import React from 'react'")
            return response(url, "text/html", '<script type="module" src="/src/main.tsx"></script>')

        with patch.object(httpx.Client, "get", fake_get):
            diagnosis = diagnose_blank_frontend("http://example.test:30010")

        self.assertEqual(diagnosis["kind"], "frontend_source_deployed")
        self.assertEqual(diagnosis["evidence"][0]["reference"], "/src/main.tsx")

    def test_blank_frontend_follow_up_keeps_the_active_diagnosis(self):
        history = [
            {"role": "user", "content": "页面空白时什么问题呢"},
            {"role": "assistant", "content": "入口可访问，但需要继续排查静态资源。"},
            {"role": "user", "content": "不用了"},
        ]

        self.assertTrue(continues_blank_frontend_diagnosis("那还是排查下上面问题看看", history))
        self.assertFalse(continues_blank_frontend_diagnosis("上面项目发布成功了吗", history))

    def test_extract_external_mysql_config_from_chinese_request(self):
        config = extract_external_mysql_config(
            "把仓储改为外置 MySQL：地址 192.168.4.16，端口 60306，"
            "数据库 wms，用户名 root，密码 example_secret。清理旧托管数据卷。"
        )
        self.assertEqual("external", config["YUNZHOU_MYSQL_MODE"])
        self.assertEqual("192.168.4.16", config["YUNZHOU_MYSQL_HOST"])
        self.assertEqual("60306", config["YUNZHOU_MYSQL_PORT"])
        self.assertEqual("wms", config["YUNZHOU_MYSQL_DATABASE"])
        self.assertEqual("root", config["YUNZHOU_MYSQL_USERNAME"])
        self.assertEqual("example_secret", config["YUNZHOU_MYSQL_PASSWORD"])

    def test_external_mysql_requires_complete_explicit_connection(self):
        self.assertEqual({}, extract_external_mysql_config("改成外置 MySQL，地址 192.168.4.16"))

    def test_failure_reply_uses_diagnosis_instead_of_outer_compose_noise(self):
        reply = format_failure_diagnosis("示例项目", "测试服务器", "202611271415", {
            "scope": "configuration",
            "summary": "后端容器启动失败：必填环境配置 AUTH_TOKEN_SECRET 未设置",
            "evidence": ["后端数据库配置缺失：AUTH_TOKEN_SECRET"],
            "advice": "补充 AUTH_TOKEN_SECRET 后重新发布",
        })

        self.assertIn("环境配置问题", reply)
        self.assertIn("AUTH_TOKEN_SECRET", reply)
        self.assertNotIn("Network", reply)
        self.assertIn("下一步：补充", reply)


if __name__ == "__main__":
    unittest.main()
