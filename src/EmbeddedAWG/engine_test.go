package main

import (
 "bytes"
 "crypto/ecdh"
 "crypto/rand"
 "encoding/hex"
 "io"
 "net"
 "encoding/json"
 "os"
 "path/filepath"
 "strconv"
 "testing"
 "strings"
 "time"
)

func keys(t *testing.T) (string,string) {
 key,err:=ecdh.X25519().GenerateKey(rand.Reader)
 if err!=nil {t.Fatal(err)}
 return hex.EncodeToString(key.Bytes()),hex.EncodeToString(key.PublicKey().Bytes())
}

func TestEmbedded(t *testing.T) { testEmbedded(t,false) }
func TestRepairEmbedded(t *testing.T) { testEmbedded(t,true) }
func testEmbedded(t *testing.T, repair bool) {
 a,ap:=keys(t)
 b,bp:=keys(t)
 h,_:=keys(t)
 udp,err:=net.ListenPacket("udp4","127.0.0.1:0")
 if err!=nil {t.Fatal(err)}
 port:=udp.LocalAddr().(*net.UDPAddr).Port
 udp.Close()
 opts:=map[string]string{"s1":"16","s2":"16","s3":"16","s4":"16","random_trailers":"true"}
 server:=config{Local:"10.77.0.1",Peer:"10.77.0.2",PrivateKey:a,PeerKey:bp,HeaderProtectionKey:h,Port:443,ListenPort:uint16(port),Settings:opts}
 client:=config{Local:server.Peer,Peer:server.Local,PrivateKey:b,PeerKey:ap,HeaderProtectionKey:h,Port:443,Endpoint:"127.0.0.1:"+strconv.Itoa(port),Settings:opts}
 if repair {
  server.AdaptiveFEC,client.AdaptiveFEC=true,true
  server.PathMTU,client.PathMTU=1400,1400
 }
 if dir:=os.Getenv("SE_AWG_TEST_DIR");dir!="" && !repair {
  for name, profile:=range map[string]config{"server.json":server,"client.json":client} {
   data,err:=json.Marshal(profile)
   if err!=nil {t.Fatal(err)}
   if err=os.WriteFile(filepath.Join(dir,name),data,0600);err!=nil {t.Fatal(err)}
  }
 }
 bad:=client
 bad.HeaderProtectionKey=""
 if _,err:=start(bad,false); err==nil {t.Fatal("missing header key accepted")}
 srv,err:=start(server,true)
 if err!=nil {t.Fatal(err)}
 defer srv.close()
 cli,err:=start(client,false)
 if err!=nil {t.Fatal(err)}
 defer cli.close()
 stream,err:=cli.dial()
 if err!=nil {t.Fatal(err)}
 defer stream.Close()
 stream.SetDeadline(time.Now().Add(10*time.Second))
 select {
 case peer:=<-srv.ready:
  defer peer.Close()
  peer.SetDeadline(time.Now().Add(10*time.Second))
  go io.Copy(peer,peer)
  sent:=make([]byte,32768)
  if _,err:=rand.Read(sent);err!=nil {t.Fatal(err)}
  if _,err:=stream.Write(sent);err!=nil {t.Fatal(err)}
  got:=make([]byte,len(sent))
  if _,err:=io.ReadFull(stream,got);err!=nil || !bytes.Equal(sent,got) {t.Fatalf("round trip failed: %v",err)}
  if !cli.refreshPath() {t.Fatal("UDP bind refresh failed")}
  if _,err:=rand.Read(sent);err!=nil {t.Fatal(err)}
  if _,err:=stream.Write(sent);err!=nil {t.Fatal(err)}
  if _,err:=io.ReadFull(stream,got);err!=nil || !bytes.Equal(sent,got) {t.Fatalf("stream lost on rebind: %v",err)}
 case <-time.After(5*time.Second):t.Fatal("no incoming stream")
 }
}

func TestBadReceipt(t *testing.T) {
 a,b:=net.Pipe()
 defer a.Close()
 defer b.Close()
 go func(){
  io.CopyN(io.Discard,b,32768)
  b.Write(make([]byte,32))
 }()
 if probe(a)==nil {t.Fatal("bogus receipt accepted")}
}

func TestTwoPeers(t *testing.T) {
 a,ap:=keys(t)
 b,bp:=keys(t)
 c,cp:=keys(t)
 h,_:=keys(t)
 udp,err:=net.ListenPacket("udp4","127.0.0.1:0")
 if err!=nil {t.Fatal(err)}
 port:=udp.LocalAddr().(*net.UDPAddr).Port
 udp.Close()
 opts:=map[string]string{"s1":"16","s2":"16","s3":"16","s4":"16","random_trailers":"true"}
 cfg:=config{Local:"10.77.0.1",PrivateKey:a,HeaderProtectionKey:h,Port:443,ListenPort:uint16(port),Settings:opts,
 Peers:[]remote{{"10.77.0.2",bp},{"10.77.0.3",cp}}}
 for _,dup:=range []remote{{"10.77.0.2",cp},{"10.77.0.3",bp}} {
  bad:=cfg
  bad.Peers=[]remote{cfg.Peers[0],dup}
  if _,err:=start(bad,true);err==nil {t.Fatal("duplicate peer accepted")}
 }
 srv,err:=start(cfg,true)
 if err!=nil {t.Fatal(err)}
 defer srv.close()
 var conns []net.Conn
 for i,key:=range []string{b,c} {
  cli,err:=start(config{Local:cfg.Peers[i].Peer,Peer:cfg.Local,PrivateKey:key,PeerKey:ap,HeaderProtectionKey:h,
   Port:443,Endpoint:"127.0.0.1:"+strconv.Itoa(port),Settings:opts},false)
  if err!=nil {t.Fatal(err)}
  defer cli.close()
  stream,err:=cli.dial()
  if err!=nil {t.Fatal(err)}
  defer stream.Close()
  stream.SetDeadline(time.Now().Add(15*time.Second))
  conns=append(conns,stream)
  select {
  case accepted:=<-srv.ready:
   defer accepted.Close()
   if !strings.HasPrefix(accepted.RemoteAddr().String(),cfg.Peers[i].Peer+":") {t.Fatal("peer mismatch")}
   if _,err:=accepted.Write([]byte{byte(i+1)});err!=nil {t.Fatal(err)}
  case <-time.After(5*time.Second): t.Fatal("no session")
  }
 }
 for i,stream:=range conns {
  var data [1]byte
  if _,err:=io.ReadFull(stream,data[:]);err!=nil || data[0]!=byte(i+1) {t.Fatal("stream isolation")}
 }
}
