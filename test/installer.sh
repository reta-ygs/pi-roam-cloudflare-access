set -eu

image=$1
engine=${CONTAINER_CLI:-docker}
work=$(mktemp -d)
out=$work/out
mkdir -m 0777 "$out"
mkdir -p "$work/expected/node_modules"
cp plugin.json plugin.ts access.ts server.ts package.json LICENSE README.md "$work/expected/"
cp -R node_modules/jose "$work/expected/node_modules/"

install_plugin() {
    "$engine" run --rm --read-only --network none --cap-drop ALL \
        --security-opt no-new-privileges --volume "$out:/out" "$image"
}

test "$("$engine" image inspect --format '{{.Config.User}}' "$image")" = 1000:1000
install_plugin
diff -qr --no-dereference "$work/expected" "$out"
install_plugin
rm "$out/plugin.json"
head -c 20 plugin.json > "$out/plugin.json.part"
chmod 0666 "$out/plugin.json.part"
ln -s /plugin/plugin.ts "$out/.unexpected"
if install_plugin; then exit 1; fi
test -L "$out/.unexpected"
test ! -e "$out/plugin.json"
rm "$out/.unexpected"
install_plugin
diff -qr --no-dereference "$work/expected" "$out"

export ROAM_TEST_CLI="$PWD/node_modules/@earendil-works/pi-roam/dist/pi-roam.js"
cp -R test "$out/"
cd "$out"
npm test
