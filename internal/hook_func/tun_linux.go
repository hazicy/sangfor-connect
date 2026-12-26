package hook_func

import (
	"os"

	"github.com/hazicy/sangfor-connect/log"
)

func CheckTUN() error {
	if os.Geteuid() != 0 {
		log.Println("TUN mode detected, but the current user is not root. This may cause issues. If you encounter problems, please run the application using sudo.")
	}
	return nil
}
