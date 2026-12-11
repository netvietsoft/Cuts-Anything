"""Negative controls for the shared cold-agent trial scorer and resource probe.

The answer fixture is synthetic: a four-digit hexadecimal parser at made-up
addresses with made-up instruction bytes.
"""

from base64 import b64encode
import copy
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

from trial import (ServerRssProbe, _memory_kib, read_resource, score_turn, summarize,
                   validate_agent_sandbox)


def fixture():
    citations = {
        "invalid_branch": {"address": "0x140001041", "bytes": "7712"},
        "cursor_store": {"address": "0x14000104d", "bytes": "488902"},
        "failure_payload_store": {"address": "0x14000105c", "bytes": "4c894010"},
        "failure_code_store": {"address": "0x140001067", "bytes": "c7401808000000"},
    }
    final = {
        "helper_address": "0x140001000", "mixed_return": 6703,
        "mixed_cursor_advance": 4, "zero_return": 0, "zero_cursor_advance": 4,
        "invalid_return": 0, "invalid_cursor_advance": 1,
        "failure_payload_offset": 16,
        "failure_payload_value": "0x1020304050607080",
        "failure_code_offset": 24, "failure_code_value": 8,
        "citations": citations,
    }
    observed = [{"address": row["address"], "size": len(bytes.fromhex(row["bytes"])),
                 "data_base64": b64encode(bytes.fromhex(row["bytes"])).decode()}
                for row in citations.values()]
    events = [
        {"type": "item.started", "item": {"type": "mcp_tool_call", "server": "subject",
                                            "id": "one", "tool": "decompile"}},
        {"type": "item.completed", "item": {"type": "mcp_tool_call", "server": "subject",
                                              "id": "one", "tool": "decompile", "status": "completed",
                                              "result": {"structuredContent": {"observed": observed}}}},
        {"type": "turn.completed", "usage": {"input_tokens": 400,
                                               "cached_input_tokens": 100,
                                               "output_tokens": 50}},
    ]
    resource = {"peak_rss_kib": 9000, "user_seconds": 1.0, "system_seconds": 0.1}
    return events, final, {"answer": final}, resource


class ScorerTests(unittest.TestCase):
    def test_tree_peak_sums_simultaneous_rss_not_independent_high_waters(self):
        if os.name != "posix":
            self.skipTest("the live benchmark uses Linux procfs")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / "subject"
            binary.write_bytes(b"binary")
            state = root / "one-trial"
            process = root / "2468"
            process.mkdir()
            (process / "exe").symlink_to(binary)
            (process / "environ").write_bytes(
                b"BORER_NO_UPDATE_CHECK=1\0XDG_STATE_HOME="
                + str(state / "state").encode() + b"\0")
            def set_process(pid, rss, high_water, children):
                folder = root / str(pid)
                folder.mkdir(exist_ok=True)
                (folder / "status").write_text(
                    f"Name:\tsubject\nVmRSS:\t{rss} kB\nVmHWM:\t{high_water} kB\n")
                child_file = folder / "task" / str(pid) / "children"
                child_file.parent.mkdir(parents=True, exist_ok=True)
                child_file.write_text(children)
            set_process(2468, 3000, 4096, "2469 2470\n")
            set_process(2469, 6000, 8000, "2471\n")
            set_process(2470, 500, 1000, "")
            set_process(2471, 500, 4000, "")
            probe = ServerRssProbe(binary, state, proc_root=root)
            probe.sample_once()
            set_process(2468, 6000, 6144, "2469 2470\n")
            set_process(2469, 1000, 8000, "2471\n")
            probe.sample_once()
            observed = {"peak_tree_rss_kib": probe.peak_tree_rss_kib,
                        "main_peak_hwm_kib": probe.main_peak_hwm_kib,
                        "samples": probe.samples, "complete_samples": probe.complete_samples,
                        "poll_interval_ms": 50,
                        "child_pids_seen": sorted(probe.child_pids_seen)}
            self.assertEqual(probe.pid, 2468)
            self.assertEqual(observed["samples"], 2)
            self.assertEqual(observed["complete_samples"], 2)
            self.assertEqual(observed["peak_tree_rss_kib"], 10000)
            self.assertEqual(observed["main_peak_hwm_kib"], 6144)
            self.assertEqual(observed["child_pids_seen"], [2469, 2470, 2471])
            resource = read_resource(root / "missing-time.txt", observed)
            self.assertEqual(resource["peak_rss_kib"], 10000)
            self.assertEqual(resource["peak_rss_source"], "procfs_tree_vmrss")
            events, final, oracle, _ = fixture()
            self.assertTrue(score_turn(events, final, oracle, 0, resource)["correct"])
            resource["peak_rss_source"] = "gnu_time"
            self.assertEqual(score_turn(events, final, oracle, 0, resource)["failure"],
                             "incomplete_process_tree_resource")

    def test_sampled_tree_cpu_tracks_process_exit_and_pid_reuse(self):
        if os.name != "posix":
            self.skipTest("the live benchmark uses Linux procfs")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / "subject"
            binary.write_bytes(b"binary")
            state = root / "trial"
            server = root / "100"
            server.mkdir()
            (server / "exe").symlink_to(binary)
            (server / "environ").write_bytes(
                b"XDG_STATE_HOME=" + str(state / "state").encode() + b"\0")

            def process(pid, start, user, system, children):
                folder = root / str(pid)
                folder.mkdir(exist_ok=True)
                task = folder / "task" / str(pid)
                task.mkdir(parents=True, exist_ok=True)
                (task / "children").write_text(children)
                (folder / "status").write_text(
                    "VmRSS:\t1000 kB\nVmHWM:\t1000 kB\n")
                fields = ["S"] + ["0"] * 20
                fields[11], fields[12], fields[19] = (
                    str(user), str(system), str(start))
                (folder / "stat").write_text(f"{pid} (subject) {' '.join(fields)}")

            process(100, 10, 10, 5, "200")
            process(200, 20, 20, 10, "")
            probe = ServerRssProbe(binary, state, proc_root=root)
            probe.sample_once()
            process(100, 10, 15, 7, "200")
            process(200, 20, 30, 12, "")
            probe.sample_once()
            process(100, 10, 20, 9, "")
            (root / "200" / "stat").unlink()
            probe.sample_once()
            process(100, 10, 21, 10, "200")
            process(200, 30, 5, 2, "")
            probe.sample_once()
            observed = probe.stop()
            self.assertEqual(observed["cpu_processes_seen"], 3)
            self.assertEqual(observed["cpu_complete_samples"], 4)
            self.assertAlmostEqual(observed["cpu_user_seconds_lower_bound"],
                                   (21 + 30 + 5) / observed["cpu_tick_hz"])
            self.assertAlmostEqual(observed["cpu_system_seconds_lower_bound"],
                                   (10 + 12 + 2) / observed["cpu_tick_hz"])
            resource = read_resource(root / "missing-time.txt", observed)
            self.assertEqual(resource["sampled_cpu_source"],
                             "procfs_sampled_tree_lower_bound")
            self.assertIsNone(resource["user_seconds"])
            self.assertIsNone(resource["system_seconds"])
            self.assertEqual(resource["sampled_user_seconds_lower_bound"],
                             observed["cpu_user_seconds_lower_bound"])

    def test_tree_includes_children_forked_by_any_thread(self):
        # cuts-mcp spawns isolation workers from `cuts-worker-{slot}`
        # threads: they are listed under that thread's task, not the main one.
        if os.name != "posix":
            self.skipTest("the live benchmark uses Linux procfs")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / "subject"
            binary.write_bytes(b"binary")
            state = root / "one-trial"
            server = root / "100"
            server.mkdir()
            (server / "exe").symlink_to(binary)
            (server / "environ").write_bytes(
                b"XDG_STATE_HOME=" + str(state / "state").encode() + b"\0")
            def write(pid, task, children, rss):
                folder = root / str(pid)
                (folder / "task" / str(task)).mkdir(parents=True, exist_ok=True)
                (folder / "task" / str(task) / "children").write_text(children)
                (folder / "status").write_text(f"VmRSS:\t{rss} kB\nVmHWM:\t{rss} kB\n")
            write(100, 100, "", 1000)
            write(100, 101, "", 1000)       # an idle thread
            write(100, 102, "200\n", 1000)  # cuts-worker-0
            write(100, 103, "201\n", 1000)  # cuts-worker-1
            write(200, 200, "300\n", 5000)  # a worker's own child
            write(201, 201, "", 7000)
            write(300, 300, "", 11)
            probe = ServerRssProbe(binary, state, proc_root=root)
            probe.sample_once()
            self.assertEqual(probe.complete_samples, 1)
            self.assertEqual(sorted(probe.child_pids_seen), [200, 201, 300])
            self.assertEqual(probe.max_tree_processes, 4)
            self.assertEqual(probe.peak_tree_rss_kib, 1000 + 5000 + 7000 + 11)
            # Thread lists stay bounded: past the limit the sample is incomplete.
            probe.MAX_THREADS_PER_PROCESS = 2
            probe.sample_once()
            self.assertEqual(probe.incomplete_samples, 1)
            self.assertTrue(probe.tree_size_limit_reached)

    def test_resource_source_remains_explicit_and_missing_is_not_a_pass(self):
        self.assertEqual(_memory_kib("VmHWM:\t5000 kB\n", "VmHWM"), 5000)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "time.txt"
            self.assertIsNone(read_resource(path)["peak_rss_kib"])
            path.write_text("Maximum resident set size (kbytes): 7100\n"
                            "User time (seconds): 1.25\n")
            resource = read_resource(path, {"peak_tree_rss_kib": 6000,
                                            "samples": 2, "complete_samples": 2})
            self.assertEqual(resource["peak_rss_kib"], 6000)
            self.assertEqual(resource["peak_rss_source"], "procfs_tree_vmrss")
            self.assertEqual(resource["gnu_time_peak_rss_kib"], 7100)
            self.assertEqual(resource["user_seconds"], 1.25)
            sampled = read_resource(path, {"cpu_user_seconds_lower_bound": 0.5,
                                           "cpu_system_seconds_lower_bound": 0.25})
            self.assertEqual(sampled["cpu_source"], "gnu_time_partial")
            self.assertEqual(sampled["sampled_cpu_source"],
                             "procfs_sampled_tree_lower_bound")
            self.assertEqual(sampled["user_seconds"], 1.25)
            self.assertEqual(sampled["sampled_user_seconds_lower_bound"], 0.5)
            fallback = read_resource(path)
            self.assertEqual(fallback["peak_rss_kib"], 7100)
            self.assertEqual(fallback["peak_rss_source"], "gnu_time")

    def test_mixed_rss_methods_cannot_rank_a_paired_cohort(self):
        events, final, oracle, _ = fixture()
        rows = []
        for pair in (1, 2):
            for arm in ("cuts", "borer"):
                source = "procfs_tree_vmrss" if arm == "cuts" else "gnu_time"
                scored = score_turn(events, final, oracle, 0,
                                    {"peak_rss_kib": 9000, "peak_rss_source": source})
                rows.append({"pair": pair, "arm": arm,
                             "process_to_turn_completed_ms": 100.0,
                             **scored})
        report = summarize(rows, 2)
        self.assertEqual(report["paired_speed_score"], "unranked")
        self.assertEqual(report["resource_sources"], ["gnu_time", "procfs_tree_vmrss"])

    def test_sampled_cpu_summary_is_diagnostic_and_mixed_methods_unranked(self):
        events, final, oracle, _ = fixture()
        rows = []
        for pair in (1, 2):
            for arm in ("cuts", "borer"):
                resource = {"peak_rss_kib": 9000,
                            "peak_rss_source": "procfs_tree_vmrss",
                            "sampled_cpu_source": "procfs_sampled_tree_lower_bound",
                            "sampled_user_seconds_lower_bound": (
                                1.0 if arm == "cuts" else 2.0),
                            "sampled_system_seconds_lower_bound": 0.5}
                scored = score_turn(events, final, oracle, 0, resource)
                rows.append({"pair": pair, "arm": arm,
                             "process_to_turn_completed_ms": 100.0,
                             **scored})
        report = summarize(rows, 2)
        self.assertEqual(report["cpu_comparison"], "diagnostic_lower_bound")
        self.assertEqual(report["cpu_source"],
                         "procfs_sampled_tree_lower_bound")
        self.assertEqual(report["cuts"]["median_sampled_server_cpu_seconds_lower_bound"],
                         1.5)
        self.assertEqual(report["borer"]["median_sampled_server_cpu_seconds_lower_bound"],
                         2.5)
        rows[0]["server_resource"]["sampled_cpu_source"] = None
        self.assertEqual(summarize(rows, 2)["cpu_comparison"], "unranked")
        for row in rows:
            resource = row["server_resource"]
            resource["sampled_cpu_source"] = None
            resource["cpu_source"] = "gnu_time"
            resource["user_seconds"] = 1.0 if row["arm"] == "cuts" else 2.0
            resource["system_seconds"] = 0.5
        exact = summarize(rows, 2)
        self.assertEqual(exact["cpu_comparison"], "comparable")
        self.assertEqual(exact["cuts"]["median_server_cpu_seconds"], 1.5)

    def test_probe_join_timeout_discards_mutable_samples(self):
        if os.name != "posix":
            self.skipTest("the live benchmark uses Linux procfs")

        class StalledThread:
            ident = 1

            def join(self, timeout):
                self.timeout = timeout

            def is_alive(self):
                return True

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / "subject"
            binary.write_bytes(b"binary")
            probe = ServerRssProbe(binary, root)
            probe.thread = StalledThread()
            probe.peak_tree_rss_kib = 9000
            probe.cpu_ticks_by_process[(1, 1)] = (100, 20)
            observed = probe.stop()
            self.assertEqual(observed["probe_stop_status"], "join_timeout")
            self.assertIsNone(observed["peak_tree_rss_kib"])
            self.assertIsNone(observed["cpu_user_seconds_lower_bound"])
            resource = read_resource(root / "missing-time.txt", observed)
            self.assertIsNone(resource["peak_rss_kib"])
            self.assertIsNone(resource["sampled_cpu_source"])

    def test_procfs_probe_finds_a_live_process_by_executable_and_trial_state(self):
        if os.name != "posix" or not Path("/proc").is_dir():
            self.skipTest("requires Linux procfs")
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / "trial"
            environment = {**os.environ, "XDG_STATE_HOME": str(state / "state")}
            with subprocess.Popen([sys.executable, "-c", "import time; time.sleep(.5)"],
                                  env=environment) as child:
                probe = ServerRssProbe(sys.executable, state, interval=.02)
                probe.start()
                child.wait(timeout=3)
                observed = probe.stop()
            self.assertGreater(observed["samples"], 0, observed)
            self.assertGreater(observed["peak_tree_rss_kib"], 0, observed)
            self.assertGreater(observed["complete_samples"], 0, observed)

    def test_procfs_probe_records_live_cpu_lower_bound(self):
        if os.name != "posix" or not Path("/proc").is_dir():
            self.skipTest("requires Linux procfs")
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / "trial"
            environment = {**os.environ, "XDG_STATE_HOME": str(state / "state")}
            code = ("import time; end=time.perf_counter()+.35; "
                    "\nwhile time.perf_counter()<end: pass")
            with subprocess.Popen([sys.executable, "-c", code],
                                  env=environment) as child:
                probe = ServerRssProbe(sys.executable, state, interval=.01)
                probe.start()
                child.wait(timeout=3)
                observed = probe.stop()
            self.assertGreater(observed["cpu_complete_samples"], 0, observed)
            self.assertGreater(observed["cpu_user_seconds_lower_bound"], 0, observed)
            resource = read_resource(Path(directory) / "missing-time.txt", observed)
            self.assertEqual(resource["sampled_cpu_source"],
                             "procfs_sampled_tree_lower_bound")
            self.assertIsNone(resource["user_seconds"])
            self.assertGreater(resource["sampled_user_seconds_lower_bound"], 0)

    def test_procfs_probe_includes_a_live_child_without_adding_separate_peaks(self):
        if os.name != "posix" or not Path("/proc").is_dir():
            self.skipTest("requires Linux procfs")
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / "trial"
            environment = {**os.environ, "XDG_STATE_HOME": str(state / "state")}
            code = ("import subprocess,sys,time; "
                    "subprocess.Popen([sys.executable,'-c','import time;time.sleep(.7)']); "
                    "time.sleep(.6)")
            with subprocess.Popen([sys.executable, "-c", code], env=environment) as parent:
                probe = ServerRssProbe(sys.executable, state, interval=.02)
                probe.start()
                parent.wait(timeout=3)
                observed = probe.stop()
            self.assertGreater(observed["complete_samples"], 0, observed)
            self.assertGreaterEqual(observed["max_tree_processes"], 2, observed)
            self.assertTrue(observed["child_pids_seen"], observed)

    def test_optional_real_mcp_process_resource_probe(self):
        executable = os.environ.get("CUTS_MCP_RESOURCE_TEST")
        if not executable or os.name != "posix":
            self.skipTest("set CUTS_MCP_RESOURCE_TEST for a real Linux MCP check")
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / "trial"
            state.mkdir()
            environment = {**os.environ, "XDG_STATE_HOME": str(state / "state")}
            process = subprocess.Popen(
                [executable, "--tools", "compact", "--store", str(state / "store"),
                 "--import-root", str(state)],
                stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, env=environment)
            try:
                probe = ServerRssProbe(executable, state, interval=.02)
                probe.start()
                time.sleep(.3)
                observed = probe.stop()
                self.assertIsNone(process.poll(), "MCP exited before measurement")
                self.assertGreater(observed["samples"], 0, observed)
                self.assertGreater(observed["peak_tree_rss_kib"], 0, observed)
                self.assertGreater(observed["complete_samples"], 0, observed)
            finally:
                if process.poll() is None:
                    process.terminate()
                process.wait(timeout=3)
                process.stdin.close()

    def test_accepts_correct_answer_only_with_original_mcp_bytes(self):
        events, final, oracle, resource = fixture()
        result = score_turn(events, final, oracle, 0, resource)
        self.assertTrue(result["correct"])
        self.assertEqual(result["mcp_tool_calls"], 1)
        self.assertEqual(result["tokens"]["input_tokens"], 400)

    def test_rejects_wrong_behavior_even_with_correct_citations(self):
        events, final, oracle, resource = fixture()
        final = copy.deepcopy(final)
        final["invalid_cursor_advance"] = 2
        result = score_turn(events, final, oracle, 0, resource)
        self.assertEqual(result["failure"], "wrong_or_missing_answer")

    def test_rejects_citation_without_successful_tool_evidence(self):
        events, final, oracle, resource = fixture()
        events[1]["item"]["status"] = "failed"
        result = score_turn(events, final, oracle, 0, resource)
        self.assertEqual(result["failure"], "missing_original_byte_mcp_evidence")

    def test_rejects_other_tools_and_missing_usage(self):
        events, final, oracle, resource = fixture()
        events.insert(0, {"type": "item.completed", "item": {"type": "command_execution",
                                                           "status": "completed"}})
        result = score_turn(events, final, oracle, 0, resource)
        self.assertEqual(result["failure"], "outside_subject_mcp")
        events.pop(0)
        events[-1].pop("usage")
        result = score_turn(events, final, oracle, 0, resource)
        self.assertEqual(result["failure"], "missing_provider_usage")

    def test_stops_on_automatic_approval_rejection(self):
        events, final, oracle, resource = fixture()
        events[1]["item"].update(status="failed", result=None,
                                 error={"message": "MCP approval rejected by automatic review"})
        result = score_turn(events, final, oracle, 0, resource)
        self.assertEqual(result["failure"], "approval_rejected")
        self.assertEqual(len(result["approval_errors"]), 1)

    def test_rejects_missing_resource_and_boolean_integer(self):
        events, final, oracle, resource = fixture()
        result = score_turn(events, final, oracle, 0, {"peak_rss_kib": None})
        self.assertEqual(result["failure"], "missing_server_resource_receipt")
        final = copy.deepcopy(final)
        final["failure_code_value"] = True
        result = score_turn(events, final, oracle, 0, resource)
        self.assertEqual(result["failure"], "wrong_or_missing_answer")

    def test_rejects_unrequested_extra_answer_fields(self):
        events, final, oracle, resource = fixture()
        final = copy.deepcopy(final)
        final["explanation"] = "unverified"
        result = score_turn(events, final, oracle, 0, resource)
        self.assertEqual(result["failure"], "wrong_or_missing_answer")

    def test_rejects_read_only_live_route_before_any_trial(self):
        with self.assertRaisesRegex(ValueError, "workspace-write"):
            validate_agent_sandbox("read-only", True)
        validate_agent_sandbox("read-only", False)
        validate_agent_sandbox("workspace-write", True)


if __name__ == "__main__":
    unittest.main()
