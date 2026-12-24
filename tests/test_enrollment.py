import json
from unittest.mock import patch,MagicMock
import unittest
import tempfile
from pathlib import Path
from badana_mcp.enrollment import submit_approved_registration,load_approved_envelope,ENROLL_URL

NOW=1798000000
def fixture():
    plan={"sdk_version":"0.7.0a4","target_audience":"alpha-api","upstream_url":"https://alpha-private/mcp","tools":[]}
    envelope={"timestamp":str(NOW),"signature":"A"*86,
              "event":{"kind":"product","id":"alpha","owner":"deployment-owner","revision":2,
                       "active":True,"manifest":plan.copy()}}
    return plan,envelope

def response(status=202,revision=2):
    r=MagicMock()
    r.status_code=status;r.headers={"content-type":"application/json"}
    r.iter_bytes.return_value=[json.dumps({"enrollmentId":"cf302b6f-4e8f-4bdb-97f8-857aa313e359","revision":revision,"state":"pending"}).encode()]
    return r

class EnrollmentTests(unittest.TestCase):
    def test_exact_manifest_signed_artifact_and_ack(self):
        plan,envelope=fixture()
        with patch("badana_mcp.enrollment.httpx.Client") as factory:
            client=factory.return_value.__enter__.return_value
            client.stream.return_value.__enter__.return_value=response()
            ack=submit_approved_registration(plan,envelope,now=NOW)
            assert ack["state"]=="pending"
            args,kw=client.stream.call_args
            assert args==("POST",ENROLL_URL)
            assert json.loads(kw["content"])==envelope["event"]
            assert kw["headers"]["X-Badana-Signature"]==envelope["signature"]
            assert factory.call_args.kwargs["trust_env"] is False
            assert factory.call_args.kwargs["follow_redirects"] is False
            assert client.stream.call_count==1
    
    def test_expired_modified_or_foreign_artifacts_never_call(self):
        for change in (lambda p,e:p.update({"upstream_url":"https://foreign/mcp"}),
                       lambda p,e:e.update({"timestamp":str(NOW-121)}),
                       lambda p,e:e["event"].update({"id":"beta"}),
                       lambda p,e:e["event"].update({"adoption":True}),
                       lambda p,e:e["event"].update({"active":False})):
            plan,envelope=fixture();change(plan,envelope)
            with patch("badana_mcp.enrollment.httpx.Client") as factory:
                with self.assertRaises(ValueError):submit_approved_registration(plan,envelope,now=NOW)
                factory.assert_not_called()
    
    def test_bad_ack_or_redirect_does_not_retry(self):
        plan,envelope=fixture()
        for r in (response(status=302),response(revision=3)):
            with patch("badana_mcp.enrollment.httpx.Client") as factory:
                client=factory.return_value.__enter__.return_value
                client.stream.return_value.__enter__.return_value=r
                with self.assertRaises(ValueError):submit_approved_registration(plan,envelope,now=NOW)
                assert client.stream.call_count==1
    
    def test_artifact_file_duplicate_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"artifact.json"
            p.write_text('{"event":{},"event":{}}')
            with self.assertRaises(ValueError):load_approved_envelope(p)
    

class StartupEnrollmentTests(unittest.TestCase):
    def test_local_manifest_generated_and_submitted_from_standard_mount(self):
        from types import SimpleNamespace
        from badana_mcp.enrollment import register_startup
        plan,envelope=fixture()
        with tempfile.TemporaryDirectory() as d:
            mount=Path(d)/"approved-enrollment.json"
            app=SimpleNamespace(standard=True,registration_plan=MagicMock(return_value=plan))
            with patch("badana_mcp.enrollment.STARTUP_ENVELOPE",mount),patch("badana_mcp.enrollment.submit_approved_registration",return_value={"state":"pending"}) as submit:
                self.assertIsNone(register_startup(app))
                submit.assert_not_called()
                mount.write_text(json.dumps(envelope))
                self.assertEqual(register_startup(app),{"state":"pending"})
                app.registration_plan.assert_called_once_with(plan["upstream_url"])
                submit.assert_called_once_with(plan,envelope)
                app.standard=False
                with self.assertRaises(ValueError):register_startup(app)
                self.assertEqual(submit.call_count,1)

    def test_lifespan_registers_before_ready_and_fails_closed(self):
        import asyncio
        from badana_mcp.obo import OBOReadOnlyApplication
        async def exercise(failure):
            app=object.__new__(OBOReadOnlyApplication)
            app.standard=True
            events=iter([{"type":"lifespan.startup"},{"type":"lifespan.startup"},{"type":"lifespan.shutdown"}])
            sent=[]
            async def receive():return next(events)
            async def send(event):sent.append(event)
            with patch("badana_mcp.enrollment.register_startup",side_effect=ValueError("private value") if failure else None) as register:
                await app({"type":"lifespan"},receive,send)
                register.assert_called_once_with(app)
            return sent
        self.assertEqual([x["type"] for x in asyncio.run(exercise(False))],
            ["lifespan.startup.complete","lifespan.startup.complete","lifespan.shutdown.complete"])
        failed=asyncio.run(exercise(True))
        self.assertEqual(failed,[{"type":"lifespan.startup.failed","message":"Approved SDK registration failed"}])
