#!/bin/sh
# Subscribe and log in to the pool, as a stratum miner does.
printf '%s\n' '{"id":1,"method":"mining.subscribe","params":["zoo-miner/1"]}' \
  '{"id":2,"method":"mining.authorize","params":["44ZooWallet","x"]}' | nc -w 3 pool.zoo.test 3333
