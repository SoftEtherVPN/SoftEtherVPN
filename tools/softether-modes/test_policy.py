"""Compile the native policy with lightweight Linux stand-ins for Cedar types."""
import pathlib
import tempfile
import subprocess
import unittest


@unittest.skipUnless(__import__("sys").platform.startswith("linux"), "Linux C harness")
class Policy(unittest.TestCase):
    def test_native_policy(self):
        path = pathlib.Path(__file__).resolve().parents[2] / "src/Cedar/Client.c"
        source = path.read_text()
        policy = source[source.index("// Reserved profile names"):source.index("// Connect\nbool CtConnect(")]
        harness = r"""#include <arpa/inet.h>
#include <assert.h>
#include <stdbool.h>
#include <wchar.h>
#include <string.h>
typedef unsigned char UCHAR;
typedef struct {UCHAR address[16];} IP;
#define IPV4(address) (&address[12])
#define IsIP4(ip) (memcmp((ip)->address,(UCHAR[12]){0},12)==0)
#define CmpIpAddr(a,b) memcmp(a,b,sizeof(IP))
#define StrToIP(ip,s) (inet_pton(AF_INET,s,memset((ip),0,16)+12)==1)
#define IPToStr(s,n,ip) inet_ntop(AF_INET,IPV4((ip)->address),s,n)
#define UniStrCmpi wcscasecmp
#define StrCmp strcmp
#define IsEmptyStr(s) (!*(s))
#define PROXY_DIRECT 0
typedef struct {wchar_t AccountName[64]; char Hostname[64],HintStr[32]; IP BindLocalIP; int ProxyType; bool UseCompress,NoUdpAcceleration,UseEncrypt;} CLIENT_OPTION;
typedef struct {CLIENT_OPTION *ClientOption; bool CheckServerCert; void *ServerCert;} ACCOUNT;
""" + policy + r"""
int main(void){
 CLIENT_OPTION in={.AccountName=L"SE-Standard",.Hostname="10.77.0.1",.UseCompress=true},out;
 ACCOUNT a={&in,true,&in};
 assert(SePrepareProfile(&a,&out)&&out.UseCompress);
 wcscpy(in.AccountName,L"SE-Performance");
 assert(SePrepareProfile(&a,&out)&&!out.UseCompress&&in.UseCompress);
 wcscpy(in.AccountName,L"se-obfuscated");
 assert(!SePrepareProfile(&a,&out));
 assert(StrToIP(&in.BindLocalIP,"10.77.0.2"));
 assert(SePrepareProfile(&a,&out)&&out.UseEncrypt&&out.NoUdpAcceleration&&!in.NoUdpAcceleration);
 in.ProxyType=1; assert(!SePrepareProfile(&a,&out)); in.ProxyType=0;
 a.ServerCert=NULL; assert(!SePrepareProfile(&a,&out)); a.ServerCert=&in;
 char *bad[]={"10.77.0.2","8.8.8.8","127.0.0.1","example.com","172.32.0.1"};
 for(int i=0;i<5;i++){strcpy(in.Hostname,bad[i]);assert(!SePrepareProfile(&a,&out));}
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            exe = pathlib.Path(tmp) / "policy"
            subprocess.run(["gcc", "-Wall", "-Werror", "-x", "c", "-", "-o", exe],
                           input=harness, text=True, check=True)
            subprocess.run([exe], check=True)
