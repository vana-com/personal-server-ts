#!/usr/bin/env bash
# Copyright The PDP-Connect Contributors
# SPDX-License-Identifier: Apache-2.0
#
# Measure one group of conformance tests, or every test: see v3/measure.sh, which this calls (same options except
# --suite-ref, --suite-patch and --kit-patch, which are gone: give --suite a PDPP checkout, and commit a kit change).
exec bash "$(dirname "$0")/v3/measure.sh" "$@"
