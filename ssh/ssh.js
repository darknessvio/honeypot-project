// C5 - Fake SSH (Team 2, Person 2) - port 2222, all interfaces, uses the ssh2 library
// TODO: create ssh/host.key once:  ssh-keygen -t rsa -b 2048 -f ssh/host.key -N ""   (not committed)
// TODO: per connection: reject first 2 passwords, accept the 3rd; POST an ssh_login event for every attempt
// TODO: fake shell with hard-coded outputs: whoami, pwd, id, ls, uname -a, cat notes.txt, cat /etc/passwd
//       unknown command -> "command not found"; POST an ssh_command event each time
// Never execute real commands.
