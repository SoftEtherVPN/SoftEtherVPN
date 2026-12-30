package main

import (
 "crypto/subtle"
 "encoding/binary"
 "io"
 "sync"

 "github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

// Private IPv4 protocol inside the authenticated tunnel. The original TCP
// datagram is preserved verbatim as the payload. No outer UDP format changes.
const frameHeader = 28
const maxInner = 1280
var be = binary.BigEndian

type block struct {
 id uint32
 route uint64
 width, seen, length, longest int
 parity, complete bool
 data [maxInner]byte
}

func (b *block) add(p []byte, length int) {
 b.longest=max(b.longest,len(p))
 b.length ^= length
 subtle.XORBytes(b.data[:len(p)],b.data[:len(p)],p)
}

// Completed groups retain only their identity and route until FIFO eviction.
type receiveSlot struct {
 id uint32
 width int
 route uint64
 active *block
}

const writeBatch = 32

type repairTun struct {
 tun.Device
 // netTun has a single reader. Receive callbacks may run concurrently.
 tx block
 scratch, parityFrame [frameHeader+maxInner]byte
 pending []byte
 recent [64]uint64
 cursor, boost int
 mu sync.Mutex
 next int
 rx [16]receiveSlot
 spare *block
 batch [writeBatch][]byte
}

func tcpPacket(p []byte) bool {
 if len(p)<40 || len(p)>maxInner || p[0]!=0x45 || p[9]!=6 ||
  int(be.Uint16(p[2:]))!=len(p) || be.Uint16(p[6:])&0x3fff!=0 {return false}
 h:=int(p[32]>>4)*4
 return h>=20 && 20+h<len(p)
}

func frame(storage,p []byte, b *block, index int) []byte {
 out:=storage[:frameHeader+len(p)]
 clear(out[:frameHeader])
 out[0],out[8],out[9]=0x45,64,253
 be.PutUint16(out[2:],uint16(len(out)))
 be.PutUint32(out[20:],b.id)
 out[24],out[25]=byte(b.width),byte(index)
 copy(out[frameHeader:],p)
 return out
}

func address(out,p []byte) {
 copy(out[12:20],p[12:20])
 var sum uint32
 for i:=0;i<20;i+=2 {sum+=uint32(be.Uint16(out[i:]))}
 for sum>65535 {sum=(sum&65535)+(sum>>16)}
 be.PutUint16(out[10:],^uint16(sum))
}

func (t *repairTun) encode(p []byte) []byte {
 if !tcpPacket(p) {return p}
 // Repeated ports + sequence number are a local retransmission hint.
 key:=be.Uint64(p[20:])
 for _,k:=range t.recent {
  if k==key {t.boost=32;break}
 }
 t.recent[t.cursor]=key
 t.cursor=(t.cursor+1)%len(t.recent)
 b:=&t.tx
 if b.seen==0 {
  b.width=8
  if t.boost>0 {b.width=4}
 }
 if t.boost>0 {t.boost--}
 out:=frame(t.scratch[:],p,b,b.seen)
 address(out,p)
 b.add(p,len(p))
 b.seen++
 if b.seen==b.width {
  t.pending=frame(t.parityFrame[:],b.data[:b.longest],b,b.width)
  be.PutUint16(t.pending[26:],uint16(b.length))
  address(t.pending,p)
  *b=block{id:b.id+1}
 }
 return out
}

func (t *repairTun) MTU()(int,error){
 mtu,err:=t.Device.MTU()
 return mtu+frameHeader,err
}

func (t *repairTun) Read(bufs [][]byte,sizes []int,off int)(int,error){
 out:=t.pending
 t.pending=nil
 if out==nil {
  n,err:=t.Device.Read(bufs,sizes,off)
  if n!=1 || err!=nil {return n,err}
  out=t.encode(bufs[0][off:off+sizes[0]])
 }
 if copy(bufs[0][off:],out)!=len(out) {return 0,io.ErrShortBuffer}
 sizes[0]=len(out)
 return 1,nil
}

func sameRoute(p,f []byte) bool {
 return tcpPacket(p) && be.Uint64(p[12:])==be.Uint64(f[12:])
}

// Deliver originals immediately. XOR is order independent; TCP still handles
// multiple losses, late duplicates and final stream ordering.
func (t *repairTun) decodeInto(f []byte, out [][]byte) [][]byte {
 if len(f)<20 || f[0]!=0x45 || f[9]!=253 {return append(out,f)}
 if len(f)<frameHeader || len(f)>frameHeader+maxInner ||
  be.Uint16(f[6:])&0x3fff!=0 ||
  int(be.Uint16(f[2:]))!=len(f) {return nil}
 id:=be.Uint32(f[20:])
 w,i:=int(f[24]),int(f[25])
 if (w!=4 && w!=8) || i>w {return nil}
 p:=f[frameHeader:]
 if i<w {
  if !sameRoute(p,f) || be.Uint16(f[26:])!=0 {return nil}
  out=append(out,p)
 } else {
  // Every original stores its length in IPv4 bytes 2..3. Their XOR
  // must match the parity metadata before we reserve a receive slot.
  if len(p)<41 || be.Uint16(p[2:])!=be.Uint16(f[26:]) {return nil}
 }
 // A late frame from group N must not reset an active group N+16.
 // Use a bounded FIFO of distinct IDs; never compare wrapping IDs by age.
 var slot *receiveSlot
 route:=be.Uint64(f[12:])
 for j:=range t.rx {
  if t.rx[j].width!=0 && t.rx[j].id==id {
   slot=&t.rx[j]
   break
  }
 }
 if slot==nil {
  slot=&t.rx[t.next]
  t.next=(t.next+1)%len(t.rx)
  buf:=slot.active
  if buf==nil {
   buf,t.spare=t.spare,nil
  }
  if buf==nil {buf=new(block)} else {*buf=block{}}
  *slot=receiveSlot{id:id,width:w,route:route,active:buf}
 }
 if slot.width!=w || slot.route!=route {return nil}
 b:=slot.active
 if b==nil {return out}
 if i==w {
  if b.parity {return nil}
  b.parity=true
  b.add(p,int(be.Uint16(f[26:])))
 } else {
  if b.seen&(1<<i)!=0 {return nil}
  b.seen|=1<<i
  b.add(p,len(p))
 }
 missing:=(1<<w)-1-b.seen
 if missing==0 {b.complete=true}
 if b.parity && missing!=0 && missing&(missing-1)==0 {
  b.complete=true
  if b.length<=b.longest && sameRoute(b.data[:b.length],f) {
   out=append(out,append([]byte(nil),b.data[:b.length]...))
  }
 }
 if b.complete {
  clear(b.data[:b.longest])
  t.spare,slot.active=b,nil
 }
 return out
}

func (t *repairTun) Write(bufs [][]byte,off int)(int,error){
 t.mu.Lock()
 defer t.mu.Unlock()
 // netTun accepts multiple inner packets. Leave room for one recovery
 // per input and never retain caller-owned slices after Write returns.
 for start:=0;start<len(bufs); {
  end:=min(start+writeBatch/2,len(bufs))
  for _,buf:=range bufs[start:end] {
   if off<0 || off>len(buf) {return start,io.ErrShortBuffer}
  }
  packets:=t.batch[:0]
  for _,buf:=range bufs[start:end] {
   added:=t.decodeInto(buf[off:],packets[len(packets):])
   packets=packets[:len(packets)+len(added)]
  }
  if len(packets)>0 {
   n,err:=t.Device.Write(packets,0)
   clear(packets)
   if err!=nil {return start,err}
   if n!=len(packets) {return start,io.ErrShortWrite}
  }
  start=end
 }
 return len(bufs),nil
}
