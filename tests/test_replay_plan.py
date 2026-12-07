import tomllib
import unittest

from capcov import replay, replay_plan


class ReplayPlanTests(unittest.TestCase):
    def test_paired_impact_prioritizes_whole_journey_and_vector(self):
        config = {
            "replay": {
                "cases": {"list": {"method": "GET", "path": "/notes", "status": 200}},
                "journeys": {"archive": {"steps": [
                    {"method": "POST", "path": "/notes", "status": 201,
                     "capture": {"id": {"json": "/id"}}},
                    {"method": "POST", "path": "/notes/{id}/archive", "status": 200},
                ]}},
            },
            "vectors": {"missing": {"method": "GET", "path": "/notes/missing", "status": 404}},
        }
        reports = [
            {"query": ["changed", ["old.go"]], "impacted_surfaces": [["http", "POST", "/notes/1/archive"]]},
            {"query": ["affected-by", "read"], "impacted_surfaces": [["http", "GET", "/notes/{id}"]]},
        ]
        result = replay_plan.plan(config, reports, step_budget=1)
        waves = result["waves"]
        self.assertEqual([w["priority"] for w in waves], ["impacted", "impacted", "remaining"])
        self.assertEqual([w["step_count"] for w in waves], [2, 1, 1])
        self.assertEqual(result["total_steps"], 4)
        fragments = [tomllib.loads(replay_plan.fragment(w["items"])) for w in waves]
        journey = replay.normalize_journeys(fragments[0]["replay"])["archive"]
        self.assertEqual(journey[0]["capture"], {"id": {"json": "/id"}})
        self.assertEqual(journey[1]["path"], "/notes/{id}/archive")
        self.assertIn("missing", replay.normalize_vectors(fragments[1]["vectors"]))
        self.assertIn("list", replay.normalize_journeys(fragments[2]["replay"]))

    def test_empty_impact_keeps_all_checks_in_remaining_waves(self):
        config = {"vectors": {"list": {"method": "GET", "path": "/notes", "status": 200}}}
        report = {"query": ["changed", ["unmapped.go"]], "impacted_surfaces": []}
        result = replay_plan.plan(config, [report], step_budget=20)
        self.assertEqual(result["waves"][0]["priority"], "remaining")
        self.assertEqual(result["total_steps"], 1)
