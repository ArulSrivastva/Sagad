# Terminal Demo Assets

This folder holds the Charm [VHS](https://github.com/charmbracelet/vhs) tape used to record `sagactl demo` catching a lying `200 OK` no-op undo and then passing the fixed idempotent undo.

## Regenerating `assets/demo.gif`

Install `vhs` and ensure `sagactl` is on your `PATH`, then run:

```bash
vhs assets/demo.tape
```

`README.md` does not embed `assets/demo.gif` until the rendered GIF is generated and committed here.
