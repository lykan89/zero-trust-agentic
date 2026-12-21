#!/usr/bin/env bash
# Need more time? Restart the safety timer: it fires session_minutes (4.5 h) from now instead.
source "$(dirname "$0")/common.sh"
tf_init session
# shellcheck disable=SC2046
terraform -chdir="$INFRA_DIR/session" apply -input=false -replace=time_static.session_start \
  $(session_vars "$(current_image_digest)") "$@"
terraform -chdir="$INFRA_DIR/session" output -raw safety_timer_fires_at_utc; echo
