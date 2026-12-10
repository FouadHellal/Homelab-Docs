# Atlas New Tab (Chrome extension)

Makes the Atlas landing page your Chrome New Tab. `newtab.js` opens the first address in
`ATLAS_URLS` that answers (Tailscale first, LAN IP second) and otherwise shows the search
page in `newtab.html`. Set the Tailscale address `sudo atlas tailscale` printed, then load
this folder at `chrome://extensions` (Developer mode, Load unpacked) or copy the two files
over your own copy and press the extension's reload button.
