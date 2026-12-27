package main

import "C"
import (
 "net"
 "net/netip"
 "sync"
 "sync/atomic"
 "time"
 "unsafe"
)

var streams sync.Map
var seq atomic.Uint64
func store(c net.Conn) C.ulonglong {
 id:=seq.Add(1)
 streams.Store(id,c)
 return C.ulonglong(id)
}

//export SeAwgStart
func SeAwgStart() C.int {
 if obtain(1)==nil {return 0}
 return 1
}

//export SeAwgStop
func SeAwgStop(server C.int) {
 state.Lock()
 defer state.Unlock()
 if e:=state.engines[server]; e!=nil {e.close(); state.engines[server]=nil}
}

//export SeAwgOpen
func SeAwgOpen(host,source *C.char,port C.uint) C.ulonglong {
 e:=obtain(0)
 if e==nil || e.peer.Addr().String()!=C.GoString(host) || e.local.String()!=C.GoString(source) || C.uint(e.peer.Port())!=port {return 0}
 c,err:=e.dial()
 if err!=nil {return 0}
 return store(c)
}

//export SeAwgAccept
func SeAwgAccept(ip *C.char,port *C.uint) C.ulonglong {
 e:=obtain(1)
 if e==nil {return 0}
 select {
 case c:=<-e.ready:
  addr,err:=netip.ParseAddrPort(c.RemoteAddr().String())
  if err!=nil || !e.authorized[addr.Addr()] {c.Close();return 0}
  copy(unsafe.Slice((*byte)(unsafe.Pointer(ip)),16),addr.Addr().String()+"\x00")
  *port=C.uint(addr.Port())
  return store(c)
 case <-time.After(200*time.Millisecond):return 0
 case <-e.done:return 0
 }
}

//export SeAwgIO
func SeAwgIO(id C.ulonglong,ptr unsafe.Pointer,size C.uint,send C.int) C.uint {
 value,ok:=streams.Load(uint64(id))
 if !ok || size==0 || size>65536 {return 0}
 c:=value.(net.Conn)
 data:=unsafe.Slice((*byte)(ptr),int(size))
 if send==0 {n,_:=c.Read(data);return C.uint(n)}
 for len(data)>0 {
  n,err:=c.Write(data)
  if err!=nil || n==0 {return 0}
  data=data[n:]
 }
 return size
}

//export SeAwgClose
func SeAwgClose(id C.ulonglong) {
 if v,ok:=streams.LoadAndDelete(uint64(id));ok {v.(net.Conn).Close()}
}

//export SeAwgLoadClient
func SeAwgLoadClient(path *C.char) C.int {
 if path==nil {return 0}
 state.Lock()
 defer state.Unlock()
 if old:=state.engines[0];old!=nil {old.close();state.engines[0]=nil}
 state.engines[0]=readProfile(C.GoString(path),0)
 if state.engines[0]==nil {return 0}
 return 1
}

//export SeAwgRefresh
func SeAwgRefresh() C.int {
 state.Lock()
 defer state.Unlock()
 e:=state.engines[0]
 if e==nil {return 0}
 if !e.refreshPath() {return -1}
 return 1
}
