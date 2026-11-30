import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from ip_check import check_exit


class ExitCheckTests(unittest.IsolatedAsyncioTestCase):
    async def check_response(self, response):
        options = {}
        endpoints = []

        class Client:
            def __init__(self, **kwargs):
                options.update(kwargs)

            async def __aenter__(self):
                return self

            async def __aexit__(self, *_):
                pass

            async def get(self, url):
                endpoints.append(url)
                if isinstance(response, Exception):
                    raise response
                return response

        with patch.dict(sys.modules, {'impit': SimpleNamespace(AsyncClient=Client)}):
            result = await check_exit('http://proxy.example.test:8080', '192.0.2.5')
        self.assertEqual(endpoints, ['https://api.ipify.org?format=json'])
        self.assertEqual(options, dict(proxy='http://proxy.example.test:8080', http3=False, verify=True, timeout=15, follow_redirects=False))
        return result

    async def test_only_matching_ip_succeeds(self):
        response = SimpleNamespace(status_code=200, content=b'{}', json=lambda: {'ip': '192.0.2.5'})
        self.assertEqual(await self.check_response(response), {'ok': True})
        response.json = lambda: {'ip': '192.0.2.6'}
        self.assertEqual(await self.check_response(response), {'failure': 'ip_mismatch'})

    async def test_http_errors_malformed_responses_and_timeouts_are_unavailable(self):
        for response in (
            SimpleNamespace(status_code=302, content=b''),
            SimpleNamespace(status_code=200, content=b'x' * 4097),
            SimpleNamespace(status_code=200, content=b'{}', json=lambda: {}),
            TimeoutError('test only'),
        ):
            self.assertEqual(await self.check_response(response), {'failure': 'verification_unavailable'})
