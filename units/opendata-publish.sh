#!/bin/sh
# Uploads every dataset that changed since its last upload to the `data` release of
# tn3w/opendata, plus abuse.tsv: ips.json curated with the iplore database.
# Run by opendata-publish.service.
set -eu
export GH_TOKEN="$(cat "$CREDENTIALS_DIRECTORY/github")"
export GH_CONFIG_DIR="$STATE_DIRECTORY/gh"
public=/srv/www/data.tn3w.dev
cd "$STATE_DIRECTORY"

publish() {
    source=$public/$1
    name=$2
    [ -f "$source" ] && [ "$source" -nt "$name.sent" ] || return 0
    rm -f "$name"
    cp -p "$source" "$name"
    gh release upload data "$name" --clobber --repo tn3w/opendata
    touch -r "$source" "$name.sent"
}

curate() {
    if [ -z "$(find iplore-full.ipl -mtime -7 2>/dev/null)" ]; then
        gh release download -R tn3w/iplore -p iplore-full.ipl -O iplore.tmp --clobber
        mv iplore.tmp iplore-full.ipl
    fi
    source=$public/abuse/ips.json
    [ "$source" -nt abuse.tsv ] || [ iplore-full.ipl -nt abuse.tsv ] || return 0
    /opt/opendata/bin/opendata curate "$source" iplore-full.ipl abuse.tmp
    mv abuse.tmp abuse.tsv
    gh release upload data abuse.tsv --clobber --repo tn3w/opendata
}

curate
publish abuse/ips.txt abuse.txt
publish abuse/ips.json abuse.json
publish crawlers/ips.txt crawlers.txt
publish crawlers/ips.json crawlers.json
publish rdns/v4/all.tsv.xz rdns-v4.tsv.xz
