.PHONY: build test test-build start controller connection-build connection-test macbook-package macbook-self-test start-t3-macbook

TEST_BUILD_DIR := $(CURDIR)/.build/tests

build:
	bash scripts/build.sh
test: test-build
	MAC_PERMISSIONS_BUILD_DIR="$(TEST_BUILD_DIR)" /usr/bin/python3 -m unittest discover -s Tests -p 'test_*.py' -v
test-build:
	MAC_PERMISSIONS_BUILD_DIR="$(TEST_BUILD_DIR)" SIGNING_IDENTITY=- bash scripts/build.sh
	MAC_PERMISSIONS_BUILD_DIR="$(TEST_BUILD_DIR)" SIGNING_IDENTITY=- bash scripts/build-connection.sh
start:
	bash scripts/start.sh --state-dir "$$PWD/build/runtime"
controller:
	/usr/bin/env python3 client/controller.py --token-file build/runtime/owner.token --open
connection-build:
	bash scripts/build-connection.sh
connection-test: test-build
	MAC_PERMISSIONS_BUILD_DIR="$(TEST_BUILD_DIR)" /usr/bin/python3 -m unittest discover -s Tests -p 'test_native_connection.py' -v
macbook-package: connection-build
	bash scripts/package-controller.sh
macbook-self-test:
	bash scripts/macbook-self-test.sh "$(PROFILE)"
start-t3-macbook:
	bash scripts/start-t3-macbook.sh
