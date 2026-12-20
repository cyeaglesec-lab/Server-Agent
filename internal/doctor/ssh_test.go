package doctor

import "testing"

func TestSSH(t *testing.T) {
	cases := []struct {
		name  string
		files []F
		want  []string
	}{
		{"not installed", nil, nil},
		{"safe", []F{{P: "/etc/ssh/sshd_config", C: "PermitRootLogin prohibit-password\nPasswordAuthentication no\n"}}, nil},
		{"debian defaults", []F{{P: "/etc/ssh/sshd_config", C: "Include /etc/ssh/sshd_config.d/*.conf\nX11Forwarding yes\n"}}, []string{"ssh.password-auth", "ssh.x11-forwarding"}},
		{"all bad", []F{{P: "/etc/ssh/sshd_config", C: "PermitRootLogin yes\nPermitEmptyPasswords yes\nMaxAuthTries 10\nProtocol 1\nCiphers aes128-cbc,aes256-ctr\n"}},
			[]string{"ssh.root-login", "ssh.password-auth", "ssh.empty-passwords", "ssh.max-auth-tries", "ssh.protocol-1", "ssh.weak-crypto"}},
		{"first value wins, dropin beats main", []F{
			{P: "/etc/ssh/sshd_config", C: "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\nPasswordAuthentication yes\n"},
			{P: "/etc/ssh/sshd_config.d/10-hardening.conf", C: "PermitRootLogin no\nPasswordAuthentication no\n"}}, nil},
		{"settings after Match are ignored", []F{{P: "/etc/ssh/sshd_config", C: "PasswordAuthentication no\nMatch User bob\n  PermitRootLogin yes\n"}}, nil},
		{"case and equals", []F{{P: "/etc/ssh/sshd_config", C: "permitrootlogin=YES\nPASSWORDAUTHENTICATION no\n"}}, []string{"ssh.root-login"}},
		{"removal list is not weak", []F{{P: "/etc/ssh/sshd_config", C: "PasswordAuthentication no\nCiphers -aes128-cbc\n"}}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := checkSSH(newEnv(t, 1000, nil, c.files...))
			if c.files == nil {
				if r.NotApplicable == "" {
					t.Fatal("want not applicable")
				}
				return
			}
			expect(t, r, c.want...)
		})
	}
}

func TestSSHUsesSshdTAsRoot(t *testing.T) {
	cmds := fakeCmds{"sshd -T": "port 22\npermitrootlogin yes\npasswordauthentication no\nmaxauthtries 6\n"}
	r := checkSSH(newEnv(t, 0, cmds, F{P: "/etc/ssh/sshd_config", C: "PermitRootLogin no\n"}))
	expect(t, r, "ssh.root-login")
}
