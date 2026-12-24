#!/bin/bash
ulimit -s "$KIB"
exec "$@"
