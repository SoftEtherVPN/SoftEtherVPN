//go:build linux

package main

import (
 "io"
 "net"
 "strconv"
 "syscall"
 "testing"
 "time"
)

func cpuTime(t *testing.T) int64 {
 var r syscall.Rusage
 if err:=syscall.Getrusage(syscall.RUSAGE_SELF,&r); err!=nil {t.Fatal(err)}
 return r.Utime.Nano()+r.Stime.Nano()
}

func TestUploadLoopback(t *testing.T) {
 for _,enabled:=range []bool{false,true} {
  t.Run(strconv.FormatBool(enabled),func(t *testing.T){
   a,ap:=keys(t)
   b,bp:=keys(t)
   h,_:=keys(t)
   sock,err:=net.ListenPacket("udp4","127.0.0.1:0")
   if err!=nil {t.Fatal(err)}
   port:=sock.LocalAddr().(*net.UDPAddr).Port
   sock.Close()
   opts:=map[string]string{"s1":"16","s2":"16","s3":"16","s4":"16"}
   server:=config{Local:"10.77.0.1",Peer:"10.77.0.2",PrivateKey:a,PeerKey:bp,HeaderProtectionKey:h,Port:443,ListenPort:uint16(port),Settings:opts,AdaptiveFEC:enabled}
   client:=config{Local:server.Peer,Peer:server.Local,PrivateKey:b,PeerKey:ap,HeaderProtectionKey:h,Port:443,Endpoint:"127.0.0.1:"+strconv.Itoa(port),Settings:opts,AdaptiveFEC:enabled}
   srv,err:=start(server,true)
   if err!=nil {t.Fatal(err)}
   defer srv.close()
   cli,err:=start(client,false)
   if err!=nil {t.Fatal(err)}
   defer cli.close()
   stream,err:=cli.dial()
   if err!=nil {t.Fatal(err)}
   defer stream.Close()
   select {
   case peer:=<-srv.ready:
    defer peer.Close()
    deadline:=time.Now().Add(15*time.Second)
    stream.SetDeadline(deadline)
    peer.SetDeadline(deadline)
    const size=4<<20
    done:=make(chan error,1)
    data:=make([]byte,size)
    cpu:=cpuTime(t)
    startTime:=time.Now()
    go func(){_,err:=io.CopyN(io.Discard,peer,size);done<-err}()
    n,err:=stream.Write(data)
    if err!=nil || n!=size {t.Fatalf("upload %d: %v",n,err)}
    if err:=<-done;err!=nil {t.Fatal(err)}
    elapsed:=time.Since(startTime)
    t.Logf("4 MiB loopback: %.2f Mbit/s, %.2f process CPU ms (both peers)",size*8/elapsed.Seconds()/1e6,float64(cpuTime(t)-cpu)/1e6)
   case <-time.After(5*time.Second):t.Fatal("no server stream")
   }
  })
 }
}
