"""The only place that starts other programs, so tests can replace it with FakeRunner.

A "command" is a list such as
["editcap", "-t", "60", "in.pcap", "out.pcap"]: the program, then its arguments.
"""
import os
import shlex
import subprocess


class CommandError(Exception):
    """A command that couldn't start, or failed while check=True."""

    def __init__(self, cmd, returncode, stderr=""):
        """Keep the details and build the message that gets printed."""
        self.cmd = cmd
        self.returncode = returncode
        self.stderr = stderr
        super().__init__(f"{cmd[0]} failed ({returncode}):\n{stderr.strip()}")


class Runner:
    """Starts programs. With dry_run=True it only prints what it would start."""

    def __init__(self, dry_run=False):
        """dry_run: print the commands instead of starting them."""
        self.dry_run = dry_run

    def run(self, cmd, check=True, env=None, input=None):
        """Run cmd (a list) and return a CompletedProcess with text stdout and stderr.

        env: variables added to the current environment, e.g. {"TZ": "UTC"} for capinfos.
        input: text for the command's stdin. It is never printed (it may be a password).
        """
        cmd = [str(c) for c in cmd]  # paths may arrive as Path objects
        if self.dry_run:
            # shlex.quote adds quotes where a shell would need them, so the line can be copied.
            words = []
            if env:
                for name, value in env.items():
                    words.append(f"{name}={shlex.quote(value)}")
            for word in cmd:
                words.append(shlex.quote(word))
            print("DRY-RUN:", " ".join(words))
            return subprocess.CompletedProcess(cmd, 0, "", "")
        result = self._execute(cmd, env, input)
        # By convention a program returns 0 when it worked.
        if check and result.returncode != 0:
            raise CommandError(cmd, result.returncode, result.stderr or "")
        return result

    def _execute(self, cmd, env, input):
        """Really start the program. Kept apart so that FakeRunner can replace just this."""
        full_env = None  # None: the program gets our environment unchanged
        if env:
            full_env = dict(os.environ)  # a copy, so ours isn't changed
            full_env.update(env)
        try:
            # capture_output: keep what it prints instead of showing it. text: give it as str.
            # errors="replace": don't crash on odd bytes.
            return subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                                  env=full_env, input=input)
        except OSError as e:  # the program doesn't exist or can't be started
            raise CommandError(cmd, 127, str(e))  # 127: what a shell returns for "command not found"


class FakeRunner(Runner):
    """Records commands and returns scripted results, for tests.

    results: consumed in order; each is a stdout string or a (returncode, stdout, stderr) tuple.
    When they run out, every command succeeds with no output.
    """

    def __init__(self, results=(), dry_run=False):
        """results: what the pretend commands answer, in order."""
        super().__init__(dry_run)
        self.results = list(results)
        self.calls = []

    def _execute(self, cmd, env, input):
        """Pretend to start the program: remember it and return the next scripted result."""
        self.calls.append({"cmd": cmd, "env": env, "input": input})
        result = self.results.pop(0) if self.results else ""
        if isinstance(result, str):
            result = (0, result, "")
        return subprocess.CompletedProcess(cmd, *result)  # *result: code, stdout, stderr
