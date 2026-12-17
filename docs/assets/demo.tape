# The README's quickstart and demo, recorded as a GIF with VHS
# (https://github.com/charmbracelet/vhs): `vhs demo.tape` writes demo.gif.
#
# Before you record:
#   - Run it in a directory that holds compose.yml: the release download of
#     the README's Quickstart, or a checkout of the repository. Before the
#     first release, run `make image` in the checkout and put
#     SG_IMAGE=signalgate-local:0.1.0-dev in its .env.
#   - Pull the images first, so that the recording shows no download:
#     `docker compose pull`, or before the first release
#     `docker compose pull postgres valkey clickhouse` (the local image is
#     in no registry).
#   - To record a first run, start with none of the stack's volumes:
#     `docker compose down -v` deletes them, with all their data.
#
# Each command waits for the prompt to come back (at most 60 s; the measured
# times are about 8.4 s for the first `up -d --wait` and 5.6 s for the demo),
# then holds 2 s. The recording leaves the stack running.
#
# The recording must show no secret. Never add `credentials show`,
# `api-keys create`, `token new` or `bootstrap init --show-secrets` to it,
# and check every frame of demo.gif before you publish it: the demo prints
# throwaway ids and a key id, never a key or a token.

Output demo.gif

Require docker

Set Shell "bash"
Set FontSize 16
Set Width 1200
Set Height 720
Set Padding 20
Set TypingSpeed 40ms

Type "docker compose up -d --wait"
Sleep 500ms
Enter
Wait@60s
Sleep 2s

Type "docker compose run --rm demo"
Sleep 500ms
Enter
Wait@60s
Sleep 2s

# Hold the last frame.
Sleep 4s
