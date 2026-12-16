"""Run the T03 transfer and disk exhaustion checks on local Linux images."""

from disposable_containers import mount, run_fixture, tmpfs


if __name__ == "__main__":
    run_fixture("T03", "core/tests/transfer_fixture.py", core_options=[
        *mount("engagements/demo/scope.yaml", "/engagement/scope.yaml"),
        # Logical capacity for the 2 GiB reserve check. Actual memory use is capped separately.
        *tmpfs("/tmp", "3g"), *tmpfs("/small", "1m"),
    ])
