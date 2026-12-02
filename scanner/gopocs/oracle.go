package gopocs

import (
	"database/sql"
	_ "embed"
	"fmt"
	"github.com/TokEat/argus/scanner/ddout"
	"github.com/TokEat/argus/scanner/structs"
	"github.com/projectdiscovery/gologger"
	_ "github.com/sijms/go-ora/v2"
	"time"
)

//go:embed dict/oracle.txt
var oracleUserPasswdDict string

func OracleScan(info *structs.HostInfo) (tmperr error) {
	starttime := time.Now().Unix()

	userPasswdList := sortUserPassword(info, resolveDict(info, "oracle.txt"), []string{"oracle"})

	for _, userPass := range userPasswdList {
		flag, err := OracleConn(info, userPass.UserName, userPass.Password)
		if flag == true && err == nil {
			return err
		} else {
			tmperr = err
			if CheckErrs(err) {
				return err
			}
			if time.Now().Unix()-starttime > (int64(len(userPasswdList)) * 6) {
				gologger.AuditTimeLogger("[Go] [Oracle] Timeout,break! %s:%v", info.Host, info.Ports)
				return err
			}
		}
	}
	gologger.AuditTimeLogger("[Go] [Oracle] done! %s:%v", info.Host, info.Ports)
	return tmperr
}

func OracleConn(info *structs.HostInfo, user string, pass string) (flag bool, err error) {
	waitCredentialAttempt(info)
	flag = false
	Host, Port, Username, Password := info.Host, info.Ports, user, pass
	dataSourceName := fmt.Sprintf("oracle://%s:%s@%s:%s/orcl", Username, Password, Host, Port)
	gologger.AuditTimeLogger("[Go] [Oracle-Brute] start try %s:%s %s/%s", Host, Port, maskUsername(Username), maskPassword(Password))
	db, err := sql.Open("oracle", dataSourceName)
	if err == nil {
		db.SetConnMaxLifetime(time.Duration(6) * time.Second)
		db.SetConnMaxIdleTime(time.Duration(6) * time.Second)
		db.SetMaxIdleConns(0)
		defer db.Close()
		err = db.Ping()
		if err == nil {
			result := fmt.Sprintf("Oracle://%v:%v:%v %v", Host, Port, Username, Password)
			// gologger.Silent().Msg("[GoPoc] " + result)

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
				GoPoc: ddout.GoPocsResultType{PocName: "Oracle-Login",
					Security:    "High",
					Target:      Host + ":" + Port,
					InfoLeft:    showData,
					Description: "Oracle弱口令",
					ShowMsg:     result},
				AdditionalMsg: "",
			})

			writeResult(info, structs.GoPocsResultType{
				PocName:     "Oracle-Login",
				Security:    "High",
				Target:      Host + ":" + Port,
				InfoLeft:    showData,
				Description: "Oracle弱口令",
			})

			flag = true
		}
	}
	return flag, err
}
