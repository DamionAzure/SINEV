#!/usr/bin/env bash
# End-to-end check. Needs ADS_LIB_DIR and no SINEV already running.
cargo build -q || exit 1
S=target/debug/sinev; T=$(mktemp -d)
$S keygen $T/key
{ echo DB_HOST=localhost; echo "BIG=$(head -c 900 /dev/zero | tr '\0' x)"; } > $T/.env
$S import $T/key $T/store database $T/.env
export SINEV_TOKEN=$($S token $T/key $T/store database)
$S serve $T/key $T/store & P=$!; sleep 0.5
$S get database production | head -c 120; echo
pids=(); for i in $(seq 20); do $S get database >$T/o$i & pids+=($!); done; wait "${pids[@]}"
echo "parallel ok: $(grep -l '"OK"' $T/o* | wc -l)/20"
SINEV_TOKEN=bad $S get database
gcc -std=c11 -Wall -Wextra -I$ADS_LIB_DIR/include -Ic c/example.c c/sinev_client.c -L$ADS_LIB_DIR -lads -Wl,-rpath,$ADS_LIB_DIR -o $T/cex || exit 1
echo "C client: $($T/cex database production | head -c 80)"
$S list $T/key $T/store
$S export $T/key $T/store database $T/out.env && $S import $T/key $T/store copy $T/out.env
echo DB_HOST=changed > $T/v2; $S import $T/key $T/store database $T/v2
echo "new: $($S run database -- printenv DB_HOST)"; $S restore $T/key $T/store database
echo "restored: $($S run database -- printenv DB_HOST)"; $S delete $T/key $T/store copy; $S list $T/key $T/store
echo "run: $($S run database -- sh -c 'echo $DB_HOST ${#BIG} token=${SINEV_TOKEN:-unset}')"
$S run database -- sh -c 'exit 7'; echo "child exit: $?"
$S run database production -- echo SHOULD_NOT_RUN; echo "denied exit: $?"
timeout 4 $S serve $T/key $T/store; echo "second server exit: $?"
echo "first still answers: $($S run database -- printenv DB_HOST)"
kill -INT $P; wait $P
echo "regions left after clean stop: $(ls /dev/shm | grep -c ads_5353_)"
echo "--- restart after kill -9"
$S serve $T/key $T/store & P=$!; sleep 0.3; kill -9 $P; wait $P 2>/dev/null
$S serve $T/key $T/store & P=$!; sleep 2.5
echo "after recovery: $($S run database -- printenv DB_HOST)"
kill -INT $P; wait $P
rm -rf $T /dev/shm/ads_5353_*
