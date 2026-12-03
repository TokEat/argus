package gopocs

import (
	_ "embed"
	"fmt"
	"github.com/TokEat/argus/scanner/ddout"
	"github.com/TokEat/argus/scanner/structs"
	"github.com/projectdiscovery/gologger"
	"golang.org/x/crypto/ssh"
	"net"
	"strings"
	"time"
)

//go:embed dict/ssh.txt
var sshUserPasswdDict string

func SshScan(info *structs.HostInfo) (tmperr error) {
	starttime := time.Now().Unix()
	gologger.AuditTimeLogger("[Go] [SSH-Brute] start try %s:%v", info.Host, info.Ports)
	defer gologger.AuditTimeLogger("[Go] [SSH-Brute] SshScan return %s:%v", info.Host, info.Ports)

	userPasswdList := sortUserPassword(info, resolveDict(info, "ssh.txt"), []string{"ssh"})

	// 每个目标只探测一次 TCP RTT，整个爆破循环复用自适应认证超时。
	authTimeout := authTimeoutFor(info.Host, info.Ports)

	for _, userPass := range userPasswdList {
		gologger.AuditTimeLogger("[Go] [SSH-Brute] start try %s:%v %v %v", info.Host, info.Ports, maskUsername(userPass.UserName), maskPassword(userPass.Password))
		flag, err := SshConn(info, userPass.UserName, userPass.Password, authTimeout)
		if flag == true && err == nil {
			return err
		} else {
			errStr := fmt.Sprintf("%v", err)
			if !strings.Contains(errStr, "unable to authenticate") {
				return err
			}
			tmperr = err
			if CheckErrs(err) {
				return err
			}
			if time.Now().Unix()-starttime > (int64(len(userPasswdList)) * 6) {
				return err
			}
		}
	}

	return tmperr
}

func SshConn(info *structs.HostInfo, user string, pass string, authTimeout time.Duration) (flag bool, err error) {
	waitCredentialAttempt(info)
	flag = false
	Host, Port, Username, Password := info.Host, info.Ports, user, pass
	Auth := []ssh.AuthMethod{ssh.Password(Password)}

	// 防御非正超时：退回历史上限，避免拨号失去超时保护。
	if authTimeout <= 0 {
		authTimeout = adaptiveAuthTimeoutCeiling
	}

	config := &ssh.ClientConfig{
		User:    Username,
		Auth:    Auth,
		Timeout: authTimeout,
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			return nil
		},
	}

	client, err := ssh.Dial("tcp", fmt.Sprintf("%v:%v", Host, Port), config)
	if err == nil {
		defer client.Close()
		session, err := client.NewSession()
		if err == nil {
			defer session.Close()
			flag = true
			var result string
			result = fmt.Sprintf("SSH://%v:%v:%v %v", Host, Port, Username, Password)
			// gologger.Silent().Msg("[GoPoc] " + result)

			shellInfo := "bash$ whoami&id&ifconfig\n"
			combo, sshErr := session.CombinedOutput("whoami&id&ifconfig")
			if sshErr == nil {
				shellInfo += string(combo)
			}

			showData := fmt.Sprintf("Host: %v:%v\nUsername: %v\nPassword: %v\n", Host, Port, Username, Password)

			info.Emit(ddout.OutputMessage{
				Type:     "GoPoc",
				IP:       "",
				IPs:      nil,
				Port:     "",
				Protocol: "",
				Web:      ddout.WebInfo{},
				Finger:   nil,
				Domain:   "",
				GoPoc: ddout.GoPocsResultType{PocName: "SSH-Login",
					Security:    "CRITICAL",
					Target:      Host + ":" + Port,
					InfoLeft:    showData,
					InfoRight:   shellInfo,
					Description: "SSH弱口令",
					ShowMsg:     result},
				AdditionalMsg: "",
			})

			writeResult(info, structs.GoPocsResultType{
				PocName:     "SSH-Login",
				Security:    "CRITICAL",
				Target:      Host + ":" + Port,
				InfoLeft:    showData,
				InfoRight:   shellInfo,
				Description: "SSH弱口令",
			})

		}
	}
	return flag, err

}
