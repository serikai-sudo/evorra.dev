---
"@mcpshield/control-plane": minor
"@mcpshield/ui": minor
---

A scannable TOTP enrolment square on the claim page, drawn in the contour and verified by decoding
it back.

The square is encoded on the server by `encodeQrMatrix` and crosses into the client form as a matrix
of `"0"`/`"1"` rows; a pure, import-free helper turns that into one `<rect>` per horizontal run, so
the encoder never enters the browser bundle and `client-graph.test.ts` fails if it ever does. Both
written forms of the key stay beside it as the manual fallback, and a render where the encoder
refuses falls back to exactly the screen that was there before.

The reason the square was deferred three times was that offline there was nothing to check its
output against. That is what the round-trip closes: the rendered rectangles are rasterised and read
back by `jsqr` — a devDependency that never ships — and have to give back the exact `otpauth://` URI
the page built. A square that quietly encoded a mangled address would be worse than no square,
because the invitee would enrol a key that can never match and would find out at the sixth digit.

`Card` now forwards its rest props, as `Alert` already did. It took a closed object of three, and a
hyphenated JSX attribute is not checked against a component's props, so four `data-testid`s written
on cards across the screens were dropped in silence with nothing for `tsc` to say about it.
