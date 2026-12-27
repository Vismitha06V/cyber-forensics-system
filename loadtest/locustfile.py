"""Load test: each simulated visitor signs in, then opens the timeline and runs checks now and then.

Run the server first:   python loadtest/run_server.py
Then:                   locust -f loadtest/locustfile.py --headless -u 250 -r 50 -t 60s \
                           --host http://127.0.0.1:8000 --only-summary

Uses the fake accounts from tests/test_api.py, so it never touches a real Supabase project.
"""
from locust import HttpUser, between, task


class Visitor(HttpUser):
    wait_time = between(1, 3)

    def on_start(self):
        # Each simulated visitor keeps its own session cookie.
        res = self.client.post("/auth/login", json={"email": "analyst@example.test",
                                                     "password": "analyst-pass-1"},
                               name="sign in")
        if res.status_code != 200:
            res.failure(f"sign-in failed with HTTP {res.status_code}")

    @task(1)
    def open_page(self):
        self.client.get("/", name="page")

    @task(5)
    def timeline(self):
        self.client.get("/timeline?limit=100", name="timeline")

    @task(2)
    def verify_original(self):
        self.client.get("/verify?copy=original", name="verify original")

    @task(1)
    def verify_tampered(self):
        self.client.get("/verify?copy=tampered", name="verify tampered")
