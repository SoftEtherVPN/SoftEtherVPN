// Embedded SoftEther transport. No kernel TUN, routing changes or local API.
package main

import (
 "context"
 "crypto/rand"
 "crypto/sha256"
 "bytes"
 "encoding/hex"
 "encoding/json"
 "errors"
 "net"
 "net/netip"
 "os"
 "runtime"
 "io"
 "path/filepath"
 "strconv"
 "strings"
 "sync"
 "time"

 "github.com/amnezia-vpn/amneziawg-go/v3/conn"
 "github.com/amnezia-vpn/amneziawg-go/v3/device"
 "github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
)

type remote struct { Peer, PeerKey string }

type config struct {
 AdaptiveFEC bool
 PathMTU int
 Peers []remote
 Local, Peer, PrivateKey, PeerKey, HeaderProtectionKey, Endpoint string
 Port, ListenPort uint16
 Settings map[string]string
}

var invalid = errors.New("invalid embedded AWG profile")
type engine struct {
 dev *device.Device
 stack *netstack.Net
 authorized map[netip.Addr]bool
 peer netip.AddrPort
 local netip.Addr
 listener net.Listener
 ready chan net.Conn
 done chan struct{}
}

func (e *engine) close() {
 close(e.done)
 if e.listener != nil { e.listener.Close() }
 e.dev.Close()
}

func peerKeys(peers []remote) []string {
 result:=make([]string,len(peers))
 for i,p:=range peers {result[i]=p.PeerKey}
 return result
}

func start(c config, server bool) (*engine,error) {
 local, err := netip.ParseAddr(c.Local)
 if err != nil || !local.Is4() || !local.IsPrivate() { return nil,invalid }
 peers:=c.Peers
 if len(peers)==0 {peers=[]remote{{c.Peer,c.PeerKey}}} else if !server || c.Peer!="" || c.PeerKey!="" {return nil,invalid}
 if c.Port==0 {return nil,invalid}
 authorized:=make(map[netip.Addr]bool)
 keys:=make(map[string]bool)
 for _,p:=range peers {
  ip,err:=netip.ParseAddr(p.Peer)
  key:=strings.ToLower(p.PeerKey)
  if err!=nil || !ip.Is4() || !ip.IsPrivate() || ip==local || authorized[ip] || keys[key] {return nil,invalid}
  authorized[ip]=true
  keys[key]=true
 }
 peer:=netip.MustParseAddr(peers[0].Peer)
 for _, key := range append([]string{c.PrivateKey,c.HeaderProtectionKey},peerKeys(peers)...) {
  raw,err := hex.DecodeString(key)
  if err != nil || len(raw)!=32 || key==strings.Repeat("0",64) {return nil,invalid}
 }
 var b strings.Builder
 put := func(k,v string){ b.WriteString(k+"="+v+"\n") }
 put("private_key",c.PrivateKey)
 put("header_protection_key",c.HeaderProtectionKey)
 if server {
  if c.ListenPort==0 || c.Endpoint!="" {return nil,invalid}
  put("listen_port",itoa(c.ListenPort))
 } else {
  ep,err:=netip.ParseAddrPort(c.Endpoint)
  if err!=nil || ep.Port()==0 || ep.Addr().Zone()!="" {return nil,invalid}
 }
 for _, key:=range []string{"s1","s2","s3","s4"} {
  n,err:=strconv.ParseUint(c.Settings[key],10,16)
  if err!=nil || n<12 || n>256 {return nil,invalid}
 }
 for k,v:=range c.Settings {
  if v=="" || len(v)>4096 || strings.ContainsAny(v,"\r\n\x00") {return nil,invalid}
  switch k {
  case "jc","jmin","jmax","s1","s2","s3","s4","h1","h2","h3","h4","i1","i2","i3","i4","i5",
   "content_padding_addition","rekey_after_time","rekey_timeout","reject_after_time",
   "keepalive_timeout","max_handshake_attempts","random_trailers":
   put(k,v)
  default: return nil,invalid
  }
 }
 for _,p:=range peers {
  put("public_key",p.PeerKey)
  put("allowed_ip",p.Peer+"/32")
 }
 if !server {put("endpoint",c.Endpoint)}
 mtu:=1280
 if c.PathMTU!=0 {
  if c.PathMTU<1280 || c.PathMTU>9000 {return nil,invalid}
  s4,_:=strconv.Atoi(c.Settings["s4"])
  // Reserve IPv6, UDP, AWG data overhead and alignment slack.
  mtu=min(mtu,c.PathMTU-40-8-32-s4-16)
 }
 if c.AdaptiveFEC {
  if len(peers)!=1 {return nil,invalid}
  mtu-=frameHeader
 }
 tun, stack, err := netstack.CreateNetTUN([]netip.Addr{local},nil,mtu)
 if err!=nil {return nil,err}
 if c.AdaptiveFEC {
  // Avoid reusing a partially received block after a one-sided restart.
  var seed [4]byte
  if _,err:=rand.Read(seed[:]);err!=nil {tun.Close();return nil,err}
  tun=&repairTun{Device:tun,tx:block{id:be.Uint32(seed[:])}}
 }
 d:=device.NewDevice(tun,conn.NewStdNetBind(),device.NewLogger(device.LogLevelSilent,""))
 if d.IpcSet(b.String())!=nil || d.Up()!=nil {d.Close(); return nil,invalid}
 e:=&engine{authorized:authorized,dev:d,stack:stack,local:local,peer:netip.AddrPortFrom(peer,c.Port),ready:make(chan net.Conn),done:make(chan struct{})}
 if server {
  ln,err:=stack.ListenTCPAddrPort(netip.AddrPortFrom(local,c.Port))
  if err!=nil {e.close(); return nil,err}
  e.listener=ln
  pending:=make(chan struct{},8)
  go func(){
   for {
    stream,err:=ln.Accept()
    if err!=nil {return}
    select {
    case pending<-struct{}{}:
     go func(c net.Conn){
      defer func(){<-pending}()
      if receipt(c)!=nil {c.Close();return}
      select {case e.ready<-c: case <-e.done: c.Close(); case <-time.After(5*time.Second): c.Close()}
     }(stream)
    default: stream.Close()
    }
   }
  }()
 }
 return e,nil
}

func (e *engine) dial() (net.Conn,error) {
 ctx,cancel:=context.WithTimeout(context.Background(),12*time.Second)
 defer cancel()
 c,err:=e.stack.DialContextTCPAddrPort(ctx,e.peer)
 if err!=nil {return nil,err}
 if err=probe(c);err!=nil {c.Close();return nil,err}
 return c,nil
}

func itoa(n uint16) string {return strconv.Itoa(int(n))}
var state struct{
 sync.Mutex
 engines [2]*engine
}
func obtain(role int) *engine {
 state.Lock()
 defer state.Unlock()
 if state.engines[role]!=nil {return state.engines[role]}
 path:=os.Getenv([]string{"SE_AWG_CLIENT","SE_AWG_SERVER"}[role])
 return readProfile(path,role)
}
const maxProfileBytes = 65536

func decodeProfile(r io.Reader) (config, error) {
 var c config
 data, err := io.ReadAll(io.LimitReader(r, maxProfileBytes+1))
 defer clear(data)
 if err != nil || len(data) > maxProfileBytes { return config{}, invalid }
 dec := json.NewDecoder(bytes.NewReader(data))
 dec.DisallowUnknownFields()
 if dec.Decode(&c) != nil || dec.Decode(new(any)) != io.EOF { return config{}, invalid }
 return c, nil
}

func readProfile(path string, role int) *engine {
 if !filepath.IsAbs(path) {return nil}
 f,err:=os.Open(path)
 if err!=nil {return nil}
 defer f.Close()
 info,err:=f.Stat()
 if err!=nil || !info.Mode().IsRegular() || info.Size()>maxProfileBytes || (runtime.GOOS!="windows" && info.Mode().Perm()&0077!=0) {return nil}
 c,err:=decodeProfile(f)
 if err!=nil {return nil}
 e,err:=start(c,role==1)
 if err!=nil {return nil}
 state.engines[role]=e
 return e
}
func main(){}

// A fixed-size preface is sent inside authenticated AWG before handing the
// stream to Cedar TLS. Bound memory, pending work and wall time on both ends.
func receipt(c net.Conn) error {
 if err:=c.SetDeadline(time.Now().Add(8*time.Second));err!=nil {return err}
 var data [32768]byte
 if _,err:=io.ReadFull(c,data[:]);err!=nil {return err}
 sum:=sha256.Sum256(data[:])
 if _,err:=c.Write(sum[:]);err!=nil {return err}
 return c.SetDeadline(time.Time{})
}
func probe(c net.Conn) error {
 if err:=c.SetDeadline(time.Now().Add(8*time.Second));err!=nil {return err}
 var data [32768]byte
 if _,err:=rand.Read(data[:]);err!=nil {return err}
 if _,err:=c.Write(data[:]);err!=nil {return err}
 var received [32]byte
 if _,err:=io.ReadFull(c,received[:]);err!=nil {return err}
 expected:=sha256.Sum256(data[:])
 if !bytes.Equal(received[:],expected[:]) {return invalid}
 return c.SetDeadline(time.Time{})
}

// Refresh only the outer sockets. Keep the virtual TCP stack and peer keys.
func (e *engine) refreshPath() bool {
 if err:=e.dev.BindUpdate();err!=nil {return false}
 e.dev.SendKeepalivesToPeersWithCurrentKeypair()
 return true
}
