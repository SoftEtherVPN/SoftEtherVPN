package main

import "C"
import (
    "bytes"
)

//export SeAwgLoadMemory
func SeAwgLoadMemory(p *C.char) C.int {
    if p == nil { return 0 }
    raw := []byte(C.GoString(p))
    defer clear(raw)
    cfg, err := decodeProfile(bytes.NewReader(raw))
    if err != nil { return 0 }
    state.Lock()
    defer state.Unlock()
    if state.engines[0] != nil { return 0 }
    e, err := start(cfg, false)
    if err != nil { return 0 }
    state.engines[0] = e
    return 1
}
