#!/bin/sh
# The assistant container's start: put the plugins the image carries into the brain's home (a
# volume), then run what the image runs. Seeding never stops the start.
python /opt/th-plugins/seed.py
exec "$@"
