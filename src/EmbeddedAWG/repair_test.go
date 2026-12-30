package main

import (
 "bytes"
 "testing"
 "io"
 "github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

func sampleTCP(i int) []byte {
 p:=make([]byte,900+i)
 p[0],p[9],p[12],p[16],p[32]=0x45,6,10,11,0x50
 be.PutUint16(p[2:],uint16(len(p)))
 be.PutUint32(p[24:],uint32(i+1))
 p[len(p)-1]=byte(i)
 return p
}

func TestRepairLoss(t *testing.T) {
 for _,w:=range []int{4,8} {
  tx:=&repairTun{}
  if w==4 {tx.boost=32}
  var frames [][]byte
  for i:=0;i<w;i++ {frames=append(frames,bytes.Clone(tx.encode(sampleTCP(i))))}
  frames=append(frames,tx.pending)
  for lost:=0;lost<=w;lost++ {
   rx:=&repairTun{}
   got:=map[string]bool{}
   for i:=w;i>=0;i-- {
    if i==lost {continue}
    for _,p:=range rx.decode(frames[i]) {got[string(p)]=true}
   }
   for i:=0;i<w;i++ {
    if !got[string(sampleTCP(i))] {t.Fatalf("width=%d lost=%d missing=%d",w,lost,i)}
   }
  }
  rx:=&repairTun{}
  for i:=2;i<w;i++ {rx.decode(frames[i])}
  if len(rx.decode(frames[w]))!=0 {t.Fatal("invented data after two losses")}
  bad:=bytes.Clone(frames[0])
  bad[12]++
  if len(rx.decode(bad))!=0 {t.Fatal("accepted mismatched source")}
  if len(rx.decode(frames[2]))!=0 {t.Fatal("duplicate contributed twice")}
  if len(rx.decode(frames[0]))!=2 {t.Fatal("late packet did not unlock recovery")}
  tx.encode(sampleTCP(0))
  if tx.tx.width!=4 {t.Fatal("repeat did not boost protection")}
 }
}

func BenchmarkRepair(b *testing.B) {
 tx,rx:=&repairTun{},&repairTun{}
 packets:=make([][]byte,128)
 for i:=range packets {packets[i]=sampleTCP(i)}
 b.SetBytes(900)
 b.ReportAllocs()
 b.ResetTimer()
 for i:=0;i<b.N;i++ {
  rx.decode(tx.encode(packets[i%128]))
  if tx.pending!=nil {rx.decode(tx.pending);tx.pending=nil}
 }
}

func TestRepairReusableBuffers(t *testing.T) {
 tx:=&repairTun{}
 p:=sampleTCP(5)
 allocations:=testing.AllocsPerRun(1000,func(){
  tx.encode(p)
  tx.pending=nil
 })
 if allocations!=0 {t.Fatalf("encoder allocations: %.2f",allocations)}
 for n:=41;n<=maxInner;n++ {
  var b block
  p:=bytes.Repeat([]byte{byte(n)},n)
  b.add(p,n)
  if !bytes.Equal(b.data[:n],p) {t.Fatalf("XOR mismatch at length %d",n)}
  b.add(p,n)
  if b.data!=[maxInner]byte{} {t.Fatalf("uncleared parity at length %d",n)}
 }
}

func TestRepairLateCollision(t *testing.T) {
 tx,rx:=&repairTun{boost:32},&repairTun{}
 tx.tx.id=16
 var frames [4][]byte
 for i:=range frames {frames[i]=bytes.Clone(tx.encode(sampleTCP(i)))}
 rx.decode(frames[0])
 rx.decode(frames[1])
 // An old group with the same low bits used to destroy group 16.
 old:=bytes.Clone(frames[0])
 be.PutUint32(old[20:],0)
 rx.decode(old)
 for _,offset:=range []int{6,12,24,26,27,frameHeader+2,frameHeader+3} {
  bad:=bytes.Clone(tx.pending)
  bad[offset]^=1
  if len(rx.decode(bad))!=0 {t.Fatal("invalid parity delivered")}
 }
 different:=bytes.Clone(tx.pending)
 different[24],different[25]=8,8
 rx.decode(different)
 rx.decode(frames[2])
 got:=rx.decode(tx.pending)
 if len(got)!=1 || !bytes.Equal(got[0],sampleTCP(3)) {t.Fatal("lost active block")}
}

func TestRepairCounterWrap(t *testing.T) {
 tx:=&repairTun{boost:32,cursor:63}
 tx.tx.id=^uint32(0)
 for i:=0;i<4;i++ {tx.encode(sampleTCP(i))}
 if tx.cursor!=3 || tx.tx.id!=0 {t.Fatal("counter did not wrap")}
 ack:=sampleTCP(0)[:40]
 be.PutUint16(ack[2:],40)
 if !bytes.Equal(tx.encode(ack),ack) || tx.tx.seen!=0 {t.Fatal("ACK changed encoder state")}
}

func (t *repairTun) decode(f []byte) [][]byte {
 return t.decodeInto(f,nil)
}

type batchSink struct {
 tun.Device
 calls, count int
 short bool
}

func (s *batchSink) Write(p [][]byte, off int)(int,error){
 s.calls++
 if s.short {return 0,nil}
 for _,packet:=range p {
  if !bytes.Equal(packet[off:],sampleTCP(s.count%4)) {return 0,io.ErrUnexpectedEOF}
  s.count++
 }
 return len(p),nil
}

func TestRepairBatchAndRelease(t *testing.T) {
 sink:=&batchSink{}
 rx:=&repairTun{Device:sink}
 tx:=&repairTun{}
 var input [][]byte
 for group:=0;group<20;group++ {
  tx.boost=4
  for i:=0;i<4;i++ {
   frame:=tx.encode(sampleTCP(i))
   if i!=3 {input=append(input,append([]byte{0},frame...))}
  }
  input=append(input,append([]byte{0},tx.pending...))
 }
 n,err:=rx.Write(input,1)
 if err!=nil || n!=len(input) || sink.count!=80 || sink.calls!=5 {t.Fatalf("write %d %v sink %+v",n,err,sink)}
 for _,slot:=range rx.rx {
  if slot.active!=nil {t.Fatal("completed group retained storage")}
 }
 for _,p:=range rx.batch {
  if p!=nil {t.Fatal("retained input")}
 }
 if rx.spare==nil || rx.spare.data!=[maxInner]byte{} {t.Fatal("uncleared spare")}
 sink.short=true
 if _,err:=rx.Write([][]byte{sampleTCP(0)},0);err!=io.ErrShortWrite {t.Fatal(err)}
 if _,err:=rx.Write(input,-1);err!=io.ErrShortBuffer {t.Fatal(err)}
}
