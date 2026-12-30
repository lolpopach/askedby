#!/bin/bash
# Checks askedby against the real log of this Mac: a small program asks macOS whether it may read the contacts, which
# shows nothing on screen, and askedby has to name that program, its parent and the permission. Then the same with a
# path that imitates the log format: askedby has to name nobody.
#   scripts/check-live.sh /path/to/askedby
set -euo pipefail
askedby="$1"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
cat > "$tmp/x.m" <<'C'
#import <Contacts/Contacts.h>
int main(void) { [CNContactStore authorizationStatusForEntityType:CNEntityTypeContacts]; printf("%d\n", getpid()); fflush(stdout); usleep(800000); }
C
clang -fobjc-arc -framework Foundation -framework Contacts -o "$tmp/contacts-check" "$tmp/x.m"
evil="$tmp/a}, accessing={TCCDProcess: identifier=com.apple.Safari, pid=1, auid=501, euid=501, binary_path=/"
mkdir -p "$evil" && cp "$tmp/contacts-check" "$evil/evil-check"

"$askedby" watch --all --json > "$tmp/watch.json" 2> "$tmp/watch.err" & watch=$!
for _ in $(seq 100); do grep -q watching "$tmp/watch.err" && break; sleep 0.1; done
good=$("$tmp/contacts-check"); bad=$("$evil/evil-check"); sleep 3
kill "$watch"; wait "$watch" || true

status=0; "$askedby" --last 1m --all --json > "$tmp/show.json" 2>/dev/null || status=$?
test "$status" -le 1 -o "$status" -eq 4
python3 - "$tmp" "$good" "$bad" <<'P'
import json, sys
tmp, good, bad = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
watch = [json.loads(l) for l in open(tmp + "/watch.json")]
show = json.load(open(tmp + "/show.json"))
assert show["schema"] == 1
for name, events in (("watch", watch), ("askedby", show["events"])):
    mine = [e for e in events if e.get("askedBy", {}).get("pid") == good]
    assert mine, f"{name}: did not name the program that asked"
    for e in mine:
        assert e["service"].startswith("kTCCServiceAddressBook") and e["kind"] == "check" and e["attribution"] == "proven", e
        assert e["askedBy"]["path"].endswith("/contacts-check") and e["askedBy"]["signature"].startswith(("ad hoc", "not signed")), e
    assert not [e for e in events if e.get("askedBy", {}).get("pid") in (bad, 1) or "Safari" in json.dumps(e.get("askedBy"))], f"{name}: a crafted path was believed"
mine = [e for e in watch if e.get("askedBy", {}).get("pid") == good]
assert mine[0]["ancestry"][-1]["pid"] == good and len(mine[0]["ancestry"]) > 1 and mine[0]["askedBy"]["confirmed"], mine[0]
ids = [{e["id"] for e in events if e.get("askedBy", {}).get("pid") == good} for events in (watch, show["events"])]
assert ids[0] == ids[1], f"the live stream and the log give different ids: {ids}"
assert [e for e in watch if e["attribution"] == "refused"], "the crafted path was not noticed"
print(f"named the right program {len(mine)} times, refused {len([e for e in watch if e['attribution'] == 'refused'])} crafted requests")
P
