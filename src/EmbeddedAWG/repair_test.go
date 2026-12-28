package main

import (
 "bytes"
 "testing"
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
