import argparse
import fcntl
import os
import pathlib
import platform
import subprocess
import sys


ROOT = pathlib.Path(__file__).resolve().parents[1]
BUILD_DIR = ROOT / ".build/tests"


def main():
    parser = argparse.ArgumentParser(description="Build and run isolated Mac Permissions tests")
    parser.add_argument("suite", choices=("all", "helper", "connection"))
    options = parser.parse_args()
    version = platform.mac_ver()[0]
    if not version:
        parser.error("Mac Permissions integration tests require macOS")
    native_available = int(version.split(".")[0]) >= 15
    if options.suite == "connection" and not native_available:
        parser.error("Native connection tests require macOS 15 or later")
    helper_only = options.suite == "helper" or not native_available
    if helper_only and not native_available:
        print("Running the helper tests. Native connection tests require macOS 15 or later.", flush=True)

    env = dict(os.environ, MAC_PERMISSIONS_BUILD_DIR=str(BUILD_DIR), SIGNING_IDENTITY="-",
               MAC_PERMISSIONS_HELPER_TESTS_ONLY="1" if helper_only else "0")
    pattern = "test_native_connection.py" if options.suite == "connection" else "test_*.py"
    BUILD_DIR.mkdir(exist_ok=True, parents=True)
    with (BUILD_DIR / ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        # An active build or test keeps the lock if this runner is interrupted.
        run_options = dict(cwd=ROOT, env=env, check=True, pass_fds=(lock.fileno(),))
        subprocess.run(["bash", "scripts/build.sh"], **run_options)
        if not helper_only:
            subprocess.run(["bash", "scripts/build-connection.sh"], **run_options)
        subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "Tests", "-p", pattern, "-v"],
                       **run_options)


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        sys.exit(error.returncode)
