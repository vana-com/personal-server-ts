#!/usr/bin/env bash
# Copyright The PDP-Connect Contributors
# SPDX-License-Identifier: Apache-2.0
#
# Measure in K product instances at once: v3/measure.sh --instances K (`--slots K` is accepted as before).
exec bash "$(dirname "$0")/v3/measure.sh" "${@/--slots/--instances}"
