#!/bin/sh
# Validates a cargo-llvm-cov summary JSON and captured test log, and prints
# "<percent> <passed>" on stdout when both represent a complete, passing run.
#
#   scripts/ci/check-coverage-report.sh coverage.json coverage.log
#
# Fails (exit 1) when either file is missing/empty, the JSON lacks a valid
# numeric line coverage percentage (0..=100, non-zero line count when present),
# any `test result:` line failed, or no passing tests were recorded. Valid
# below-threshold runs whose tests all passed still succeed so badges reflect
# the measured percentage.
set -eu

summary_json=${1:?coverage.json}
coverage_log=${2:?coverage.log}

if [ ! -s "$summary_json" ]; then
    echo "check-coverage-report: missing or empty coverage summary $summary_json" >&2
    exit 1
fi
if [ ! -s "$coverage_log" ]; then
    echo "check-coverage-report: missing or empty coverage log $coverage_log" >&2
    exit 1
fi

if ! raw_percent=$(jq -ser '
    select(length == 1)
    | .[0]
    | select(type == "object" and (.data | type == "array") and (.data | length > 0))
    | .data[0].totals.lines
    | select(type == "object")
    | select((has("count") | not) or (.count | type == "number" and . > 0))
    | .percent
    | select(type == "number" and (isnan | not) and (isinfinite | not) and . >= 0 and . <= 100)
' "$summary_json" 2>/dev/null); then
    echo "check-coverage-report: invalid or incomplete coverage summary in $summary_json" >&2
    exit 1
fi

percent=$(awk -v p="$raw_percent" 'BEGIN { printf "%.1f", p }')

passed=$(awk '
    /^test result:/ {
        if ($0 ~ /^test result: ok\. [0-9]+ passed; 0 failed;/) {
            ok_count++
            n = $4 + 0
            passed += n
        } else {
            bad_count++
        }
    }
    END {
        if (bad_count > 0 || ok_count == 0 || passed == 0) {
            exit 1
        }
        print passed
    }
' "$coverage_log") || {
    echo "check-coverage-report: missing, incomplete, or failing test summaries in $coverage_log" >&2
    exit 1
}

printf '%s %s\n' "$percent" "$passed"
