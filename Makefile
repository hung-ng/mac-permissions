.PHONY: build test helper-test start controller connection-build connection-test macbook-package macbook-self-test start-t3-macbook

build:
	bash scripts/build.sh
test:
	/usr/bin/python3 scripts/run-tests.py all
helper-test:
	/usr/bin/python3 scripts/run-tests.py helper
start:
	bash scripts/start.sh --state-dir "$$PWD/build/runtime"
controller:
	/usr/bin/env python3 client/controller.py --token-file build/runtime/owner.token --open
connection-build:
	bash scripts/build-connection.sh
connection-test:
	/usr/bin/python3 scripts/run-tests.py connection
macbook-package: connection-build
	bash scripts/package-controller.sh
macbook-self-test:
	bash scripts/macbook-self-test.sh "$(PROFILE)"
start-t3-macbook:
	bash scripts/start-t3-macbook.sh
