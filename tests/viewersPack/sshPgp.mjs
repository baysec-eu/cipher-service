// SSH / OpenPGP / age / minisign / signify viewers (part of tests/viewersPack.test.mjs).
// Fixtures were generated with ssh-keygen (OpenSSH, macOS), the Python pgpy and age libraries, openpgp.js,
// py-minisign and PyNaCl (signify format). Expected values come from ssh-keygen -l / -L / -F,
// gpg --list-packets / --show-keys (GnuPG 2.4.7) and openpgp.js (v6 keys, which gpg 2.4 cannot read).
const F = {"rsaPub":"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCnop2UVzB1PS3zDHmo8yVLNtbCbGUMcKVQK5sSKeAX4Gb5e/d2MUs+oN1n0Dq8X5x4laYGvuz1l0FguzMts4GGWvyYkJlNQr6CmZKKk57FCvtWa00HKG7d4jc5KKABicyo7V9E5uefkQmUQc9N7J8CgcX4D7Y25KXWoQKyRnTTSSpTYFOU9vYjxaSPiUZtYJIC4Z00oC1s+am1JlFesWhRw+RMWhwb6R0hgYlLXdYW1SvoZY07jNIE88Zlv8dYLaxSDueUwed+ZAsWnK7fvFyhCiKOx5Gq2HxSONrYW4TJV1FUm8KMZW9cilrWtvDY16W/QLZtUKsZ3HflD3Mq1p+H rsa@test\n",
  "edPub":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPi6QYo9RUt2epBcD1aZ8bzVQL7bV5VKSO8xQ51aH21e ed@test\n",
  "ec256Pub":"ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBJFadu8wBt6SSG30z6nio5g/V3/NLqGu+K+3v6TqTTwfhvoLJVGYWBLxlQX/MJ9eCviiHaJBUoAhuMX7xvdnAFU= ec256\n",
  "ec384Pub":"ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBIMcU+tFQXE6LXWzufFEKq2d5lmFDqQ+JdQRf/0grunrlJX13SQiMuYi2bzmD6HrpHthRfQQ/GdUWertzuvBLrjy1pLGeiVqjp7vk+jt+I45pI9ppk11mjFUr4hJzIx+kw== ec384\n",
  "ec521Pub":"ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBAByR/CnJeJ0QsLEXnG8bAXk9lLOUwt9ZpVCBcDnr4GshmijmmBE29ushsTJ0GzNp5Lx15NHU96ml+FsKE/XWf5Z0gAX/cQzQEXUCp8vE7MDx0NYMKXiI8XjwiqvrNL2IX/ZxqC59uzYEeuHCEdmVQxOm3xLaL0munmPCbquk1gkDrLXtw== ec521\n",
  "edRfc":"---- BEGIN SSH2 PUBLIC KEY ----\nComment: \"256-bit ED25519, converted by krystian@Krystians-MacBook-Air\"\nAAAAC3NzaC1lZDI1NTE5AAAAIPi6QYo9RUt2epBcD1aZ8bzVQL7bV5VKSO8xQ51aH21e\n---- END SSH2 PUBLIC KEY ----\n",
  "edCert":"ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIOk7jvoo4Dy3D5tVIX6CRjD8nRSKkQR42iOViAuqfA1SAAAAIPi6QYo9RUt2epBcD1aZ8bzVQL7bV5VKSO8xQ51aH21eAAAAAAAAACoAAAABAAAACXVzZXItaWQtMQAAABAAAAAFYWxpY2UAAAADYm9iAAAAAGd0d3AAAAAAcNvKcAAAAEYAAAANZm9yY2UtY29tbWFuZAAAAA0AAAAJL2Jpbi9kYXRlAAAADnNvdXJjZS1hZGRyZXNzAAAADgAAAAoxMC4wLjAuMC84AAAAggAAABVwZXJtaXQtWDExLWZvcndhcmRpbmcAAAAAAAAAF3Blcm1pdC1hZ2VudC1mb3J3YXJkaW5nAAAAAAAAABZwZXJtaXQtcG9ydC1mb3J3YXJkaW5nAAAAAAAAAApwZXJtaXQtcHR5AAAAAAAAAA5wZXJtaXQtdXNlci1yYwAAAAAAAAAAAAAAMwAAAAtzc2gtZWQyNTUxOQAAACDLAt2y1Xix+kkzHscvVnfEP3+ds56c9VLER8YCktEvoAAAAFMAAAALc3NoLWVkMjU1MTkAAABAVGxE24ZxmvAB43GTzf+gwgWmzz0AjuCNO1SeXeSOOvrPmZ/ZKigE1Bh4X+yyWtymyK3YqgG5B5IGbLKbx4qUCA== ed@test\n",
  "rsaCert":"ssh-rsa-cert-v01@openssh.com AAAAHHNzaC1yc2EtY2VydC12MDFAb3BlbnNzaC5jb20AAAAgwJZpu1A7LvV6p/ecGWeb6xh5K4OQ6W/sGKxzwbLW2XcAAAADAQABAAABAQCnop2UVzB1PS3zDHmo8yVLNtbCbGUMcKVQK5sSKeAX4Gb5e/d2MUs+oN1n0Dq8X5x4laYGvuz1l0FguzMts4GGWvyYkJlNQr6CmZKKk57FCvtWa00HKG7d4jc5KKABicyo7V9E5uefkQmUQc9N7J8CgcX4D7Y25KXWoQKyRnTTSSpTYFOU9vYjxaSPiUZtYJIC4Z00oC1s+am1JlFesWhRw+RMWhwb6R0hgYlLXdYW1SvoZY07jNIE88Zlv8dYLaxSDueUwed+ZAsWnK7fvFyhCiKOx5Gq2HxSONrYW4TJV1FUm8KMZW9cilrWtvDY16W/QLZtUKsZ3HflD3Mq1p+HAAAAAAAAAAkAAAABAAAAAnUyAAAACQAAAAVjYXJvbAAAAAAAAAAA//////////8AAAAAAAAAggAAABVwZXJtaXQtWDExLWZvcndhcmRpbmcAAAAAAAAAF3Blcm1pdC1hZ2VudC1mb3J3YXJkaW5nAAAAAAAAABZwZXJtaXQtcG9ydC1mb3J3YXJkaW5nAAAAAAAAAApwZXJtaXQtcHR5AAAAAAAAAA5wZXJtaXQtdXNlci1yYwAAAAAAAAAAAAAAaAAAABNlY2RzYS1zaGEyLW5pc3RwMjU2AAAACG5pc3RwMjU2AAAAQQQFcvzvnIPGrrkrj/ZTjmJC8fsgv0YcCgtTzN4XmG1x7bxW8dtArmMiLEOV18KMfqBv96yqh8aQM1ZG/8v8sd8bAAAAZAAAABNlY2RzYS1zaGEyLW5pc3RwMjU2AAAASQAAACBAQK2/ETD9EH7LyICiFK1sxDFXrdmgoMgjeBNm6+v3NQAAACEAiaHe70y43bCvUoLVPf/DQXbPdgEkDmi2vs3DPghYPRc= rsa@test\n",
  "ec256Cert":"ecdsa-sha2-nistp256-cert-v01@openssh.com AAAAKGVjZHNhLXNoYTItbmlzdHAyNTYtY2VydC12MDFAb3BlbnNzaC5jb20AAAAg5eF/0TFfu5grN6cv6PGvD1Dx9Wc/zMnOT3WfIzIR73sAAAAIbmlzdHAyNTYAAABBBJFadu8wBt6SSG30z6nio5g/V3/NLqGu+K+3v6TqTTwfhvoLJVGYWBLxlQX/MJ9eCviiHaJBUoAhuMX7xvdnAFUAAAAAAAAABwAAAAIAAAAGaG9zdC14AAAAFAAAABBob3N0LmV4YW1wbGUuY29tAAAAAAAAAAD//////////wAAAAAAAAAAAAAAAAAAARcAAAAHc3NoLXJzYQAAAAMBAAEAAAEBAPuGO7oB2Hl6cq+i5psNAWT1SsQ9GqcoHShN9HWK8xl/u3Uq3f/OA3aokHpqPFjWfyVRa3vLYG8HmficK5DkVxuY43f0mD0MTFx5irq4NJbMjQEuLdxzcKm26mbtKUYHa/9FSiNM5xh+obWPkASAnb1P8SacCAK9ELrOGO+jiXpJYim8ec+NXjd3pEawrkd0T6DcR+JHRpyGC1e/D86xTYGKzOCAeitvLsnvuWjYlTG5pt1+1Z7uh4xQzelRPHHxVqrUklIxIL6aatAGAz+CTIu8yrcuihsr2GucE92+cFl9hUm04+WqFQba+9NcAZuxfVZNDNOAXZwIejFS9NR/gRcAAAEUAAAADHJzYS1zaGEyLTUxMgAAAQB1gOXEsLeTgnwbc/25GokWLIMUTqWgycljyQvn0B/MyUoamzhxjWSwPtxe/mQxrlVzbDYyhygjFxQ8386Z7Znj2I0oPOC8Mh2Vk5Yf8Xupqa0OIcTA/xoFPMwY6+wz4oQGd3eaNhNEoyxcvuaHmLZGJDDNUayoJKk/DrxlGqHO7uVOxBURFLSWz51DjW5qCCmkTBXv+fjX1eQAueZ5t4ex0lIHHPIplsiGVKTX4VyBQwQ1EjU/5TNyKCF7ZIbwyUlxZMI5rM87Ag4L2Vqx58uEIqKSEbGxcPx5Q8rjMKg5XPH9+v+j1HtGl5CZZH2+/rsiu88IrbxEYvGZYR1raDF/ ec256\n",
  "edPriv":"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\nQyNTUxOQAAACD4ukGKPUVLdnqQXA9WmfG81UC+21eVSkjvMUOdWh9tXgAAAJC6bLVKumy1\nSgAAAAtzc2gtZWQyNTUxOQAAACD4ukGKPUVLdnqQXA9WmfG81UC+21eVSkjvMUOdWh9tXg\nAAAEAXffgonquTbAz/iNwFOCCLrioHj958xraSTnFpOH/MKfi6QYo9RUt2epBcD1aZ8bzV\nQL7bV5VKSO8xQ51aH21eAAAAB2VkQHRlc3QBAgMEBQY=\n-----END OPENSSH PRIVATE KEY-----\n",
  "edEnc":"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABCWzAsMYb\n3I6SOcQUyN2B4NAAAAEAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIEcFiMCmAgLJGKAQ\n7p2TPHmLH/BteoFUehrpjpmXWNcBAAAAkCMAMh/6NZjZF302aSj5HB+75Vukn6rPGVOFUT\nXugAEMUF6i6UUNeVvlAUzDVT9Abu9e5d3j2V0E9pfvvrUHUnR9gP63nX30J1wLeP7vUyIV\nhzrYUAV22wdN2dPKr8fIXyHyv1Hy9QVNqMuavFVi+e2wDNBy6in3f9fRDXhp6dW7X/Oa99\nuY/OR/skxSIqzQfA==\n-----END OPENSSH PRIVATE KEY-----\n",
  "ec384Priv":"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAiAAAABNlY2RzYS\n1zaGEyLW5pc3RwMzg0AAAACG5pc3RwMzg0AAAAYQSDHFPrRUFxOi11s7nxRCqtneZZhQ6k\nPiXUEX/9IK7p65SV9d0kIjLmItm85g+h66R7YUX0EPxnVFnq7c7rwS648taSxnolao6e75\nPo7fiOOaSPaaZNdZoxVK+IScyMfpMAAADQLBTteywU7XsAAAATZWNkc2Etc2hhMi1uaXN0\ncDM4NAAAAAhuaXN0cDM4NAAAAGEEgxxT60VBcTotdbO58UQqrZ3mWYUOpD4l1BF//SCu6e\nuUlfXdJCIy5iLZvOYPoeuke2FF9BD8Z1RZ6u3O68EuuPLWksZ6JWqOnu+T6O34jjmkj2mm\nTXWaMVSviEnMjH6TAAAAMFSDCw+BoJ9sYSnF/YL15FnKj0gZDQ06TLBPzJ576/0QmxckbY\nj3a4UsIH1v5dJeCwAAAAVlYzM4NAECAw==\n-----END OPENSSH PRIVATE KEY-----\n",
  "rsaPem":"-----BEGIN RSA PRIVATE KEY-----\nMIICXgIBAAKBgQCuxTVk6VOXGqcKxKjmvgNsU1rWCr+K6tXRL30PMiVY30/YVBKR\n2Hj2O595ItS1sZBasjqGMMMHH7cy6fiOiZuI0/5vML+8ubsfwZQvgPXQyrQu2ivA\nDUlbvEl4/LR99pWCazsvQ/LoKcmGXIxfxPyxKLHRiqzRGwYxo6RUtNKXIwIDAQAB\nAoGBAKsbMppYgdlHY9F8FqzJzYop1Z4HKd506d+CsdrFyqDHCWIPdZrKqCrS1t//\nROeaL21MX1XvuZFo8LBtN0c93EIskVqpg87H4jaKjVsLrKDxP3unFJ76E3/XLnRs\nJ36VwzoE+DqWqkTVzFtCICdC+BvguwMgN/msAY57q8HZvI+pAkEA2Rp+ekR2jT+I\njmlqY2aOJ9Lw1hYbiQ8YA51pNd38QebPYFgjUrL5fqn4ENUeWZcGKvdPvfC7RaIh\nanRvUi2N1QJBAM4VGBvnxMO7zCJNbF+UrRDQbOwXsXTuwdZjIw6iqOWeWI1dl6GL\nmPt/b3flza6KaC+YDzDSybQaTSCa0EsG9RcCQDVTBZfAcyH0ZfUcvU3W5bmwXQko\nevDqLSrOIgZiFNCXAX6Xh22Lmi5bTxvLTN4ScyhggEyV8VmEHhMIsEMN/1UCQQC/\nAFQBARWgJ/1xyXppN/4TOGnLg8YoT2V+UxHZ7a5GazU9iIIR6rVWW20vneC9JXCc\ns/1YTfU+JKZZUsM81mzvAkEAw238rmuf7+p7KicqAsExqIW4iFUeE2ZtQijJNYQB\nM5r19Qh6dmlTPf369ckxzwYbpmZt/GVa99RFTSP5e0EDCQ==\n-----END RSA PRIVATE KEY-----\n",
  "rsaPemEnc":"-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,C0DE30CCBBC1E07B2874301FA1821488\n\nOBevjknq4emUFxwMFb7PonTsK7Ik+cGATE9uP0xpjSccBy6Dm+0niSPAWFabUOk+\nbkb8ZrJGjH46cJ7LFLQ/R4UDoEccbv3f09/YHfTAkEWGqTrUGnxRlf9r9cnA2Bny\n/P6bIGC3sjAHUiwEun6/Bek8N+lOEGNib9VDVkGq8LqfOXQEs9iBOeC3qG3OD9jt\n9mRGvmidcc9ulViKH58lFhJTvukOyL3kk77NVkuPu42fzuS5tZA4wLugvGe1RNc7\n/vtFpqog1lT0ISMe1Hzf5B5WxQHzpvE6PXRPknFE3Re4SZgVc0P8UgcyugZhUy1B\nmZXlO8yJrnxelaA+kdPAKDHLN6BPGTigKUYZ2uYK6Al5aG2eK65AnAZ3xmB8qPIX\n6YuaMedXtRBtU+++SYvAW8ZAIEQigxXPMmH+jwsyCEUoiemF80NORVTQ6cgu9ffP\n30SwIUrrxY15IB1FHhuT4MzFXZe+kMiobbhp5YSuO2eruO8ZOMDe4auWEr8Zrtbb\nUcibWw5k/i8NUYnDBu8YMTpIQwUGuXscPphkxXtdulEKBZ0eUtSxXBURKH8AGPQI\nsNFA0cCTiVZI3yNTns1h8j0HTDqa//R2BQIu5v6A7svi99p+q4bTbsZ7lUA43+0f\nouCTHTQIwFf9s8uZ+HPbKZR9iYZsz6gpsKiMVTM/r4f6C3X3LW/eV4mXHz6vDT6q\nKqx1cEHZfc0gIn6wCSCd2B7uME1OsFgPOwVrT2PgjwNUSyyEbUGAX9KjmytZIUU5\nHb+hCtA81rj2Ur2WgdXrxxiNP+oysx3GuWvp5g+cyC880kGavXlJYWqbxg7h9JCl\n-----END RSA PRIVATE KEY-----\n",
  "ecPem":"-----BEGIN EC PRIVATE KEY-----\nMIIBaAIBAQQgcKvy5GWuFpg1V1LL3mFd41+lSBOsJoBw1DWcHX9us/iggfowgfcC\nAQEwLAYHKoZIzj0BAQIhAP////8AAAABAAAAAAAAAAAAAAAA////////////////\nMFsEIP////8AAAABAAAAAAAAAAAAAAAA///////////////8BCBaxjXYqjqT57Pr\nvVV2mIa8ZR0GsMxTsPY7zjw+J9JgSwMVAMSdNgiG5wSTamZ44ROdJreBn36QBEEE\naxfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpZP40Li/hp/m47n60p8D54W\nK84zV2sxXs7LtkBoN79R9QIhAP////8AAAAA//////////+85vqtpxeehPO5ysL8\nYyVRAgEBoUQDQgAE31/jpX35jnxi1+yyfeXdzenOChufbohb2qsqRBiOm1aN3XBX\nodVNAfDOOquTi4k0U+5qebJ0gX0VrHZYvSZSSw==\n-----END EC PRIVATE KEY-----\n",
  "khh":"|1|yXC4+plHTt9ukJW6CLwAZkd2QTU=|/KgI0Xq1fq1NzLM0h4G0cwQcNSM= ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPi6QYo9RUt2epBcD1aZ8bzVQL7bV5VKSO8xQ51aH21e\n|1|3g64LqZymERxvtJL54sUY26pTlE=|4POhTwUP+/+hBogeMAxlmCIywuc= ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPi6QYo9RUt2epBcD1aZ8bzVQL7bV5VKSO8xQ51aH21e\n|1|c9KKPVmlQJdwvhG6D8cAxYxPR5o=|gNzLGXnXjHbuyY2KAhS2Xa7U9DQ= ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBJFadu8wBt6SSG30z6nio5g/V3/NLqGu+K+3v6TqTTwfhvoLJVGYWBLxlQX/MJ9eCviiHaJBUoAhuMX7xvdnAFU=\n@cert-authority *.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMsC3bLVeLH6STMexy9Wd8Q/f52znpz1UsRHxgKS0S+g\n@revoked bad.example.com ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCnop2UVzB1PS3zDHmo8yVLNtbCbGUMcKVQK5sSKeAX4Gb5e/d2MUs+oN1n0Dq8X5x4laYGvuz1l0FguzMts4GGWvyYkJlNQr6CmZKKk57FCvtWa00HKG7d4jc5KKABicyo7V9E5uefkQmUQc9N7J8CgcX4D7Y25KXWoQKyRnTTSSpTYFOU9vYjxaSPiUZtYJIC4Z00oC1s+am1JlFesWhRw+RMWhwb6R0hgYlLXdYW1SvoZY07jNIE88Zlv8dYLaxSDueUwed+ZAsWnK7fvFyhCiKOx5Gq2HxSONrYW4TJV1FUm8KMZW9cilrWtvDY16W/QLZtUKsZ3HflD3Mq1p+H\n",
  "ak":"command=\"/usr/bin/rsync --server $SSH_ORIGINAL_COMMAND\",from=\"10.0.0.0/8,!10.0.0.1\",no-pty,environment=\"LD_PRELOAD=/tmp/x.so\",expiry-time=\"20200101\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPi6QYo9RUt2epBcD1aZ8bzVQL7bV5VKSO8xQ51aH21e ed@test\nssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCnop2UVzB1PS3zDHmo8yVLNtbCbGUMcKVQK5sSKeAX4Gb5e/d2MUs+oN1n0Dq8X5x4laYGvuz1l0FguzMts4GGWvyYkJlNQr6CmZKKk57FCvtWa00HKG7d4jc5KKABicyo7V9E5uefkQmUQc9N7J8CgcX4D7Y25KXWoQKyRnTTSSpTYFOU9vYjxaSPiUZtYJIC4Z00oC1s+am1JlFesWhRw+RMWhwb6R0hgYlLXdYW1SvoZY07jNIE88Zlv8dYLaxSDueUwed+ZAsWnK7fvFyhCiKOx5Gq2HxSONrYW4TJV1FUm8KMZW9cilrWtvDY16W/QLZtUKsZ3HflD3Mq1p+H rsa@test\nrestrict,cert-authority,principals=\"alice\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMsC3bLVeLH6STMexy9Wd8Q/f52znpz1UsRHxgKS0S+g ca\n",
  "pgpRsaSecEnc":"-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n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\n3SXE\n=Tx5B\n-----END PGP PRIVATE KEY BLOCK-----\n",
  "pgpEcPub":"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nxlIEaxmdBRMIKoZIzj0DAQcCAwT/OeqC0SRnvUoS2AboYBnivBfNlbXt4OcqmQdS\njZ7m4PkJXvbG2yMcyIBTZOqM1zL0GV/RBIiZCPQYztFqJ7oXzSJCb2IgRUNEU0Eg\nKHRlc3QpIDxib2JAZXhhbXBsZS5jb20+wosEExMIADMFAmsZnQUCGwMFCQHhM4AC\nCwkDFQgKAhYCAh4BFiEEGpeC22LFPtJItoOgCaiWM9gWkuMACgkQCaiWM9gWkuNC\nKwEA1ki2BUBUeqnE2isDCN9VxeHnwkFQZtaQ7mI7wCfuOtkBAJi26aTvJ58QXieG\ncIbX9HbMCSBhjexA4J2pFaGgIZdWzlYEaxmdBRIIKoZIzj0DAQcCAwTclMvqAPqx\ns9MmQPVvDov5Z6LH06oVdycX4VSKaqfJV3dMVExUtkTR6OPbcSHz3EzW8JoSihGG\nrx5fNjiLirJaAwEIB8J4BBgTCAAgBQJrGZ0FAhsMFiEEGpeC22LFPtJItoOgCaiW\nM9gWkuMACgkQCaiWM9gWkuNplwEAq7dtDZgrk8maW/XEIUHeScChx5j1oWmnnwnI\nf++HHLMA/iSm9m3eAu1S12zljaeov4zpWEQiXXnwWb3gdQO3Xna/\n=h1WX\n-----END PGP PUBLIC KEY BLOCK-----\n",
  "pgpEdSecEnc":"-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nxYYEaxmdBRYJKwYBBAHaRw8BAQdAMgKwxxl9dfp2l6KjjJhgNOuf2kKkUKzhKLXH\nz1E76lr+CQMIwK0CZV38Xx3/DN9Awt0g5LW2TEd6dkkJlUvUYd/iuVEJPLI9PULA\nukKaJJLsuMw+fjUo+PHAriJCbHTLKtBTWNnRKezZ+qKQienp6ty6nM0jQ2Fyb2wg\nRWQgKHRlc3QpIDxjYXJvbEBleGFtcGxlLmNvbT7CiwQTFggAMwUCaxmdBQIbAwUJ\nAeEzgAILCQMVCAoCFgICHgEWIQSgXGo9TGKw6PpRSNSS4nvR/6SceAAKCRCS4nvR\n/6SceIIOAQDg1hjpw2RDltiAjfA+dFc1bhwAdInJso4uKwkndJx38gEAv++asvgU\nHfeAzKDBjIN3VWvhxFitTXJ45LO64QHx0QvHiwRrGZ0FEgorBgEEAZdVAQUBAQdA\nHHIppKpau8zHwUC2hsQjfQBtPPbrHSv8hz9RIvi2HWsDAQgH/gkDCJJrLOWrvqQ7\n/6kiN0g82BkPXOCkwZrOauu/HviM75W3bDUGv522YZVHoJ5mc3J4lOA45l/vDVHq\nAZAkpn5ozARhZXJGkDSDmQvUsvjUpPzCeAQYFggAIAUCaxmdBQIbDBYhBKBcaj1M\nYrDo+lFI1JLie9H/pJx4AAoJEJLie9H/pJx4UAUA/RXckwgr+CZVbDL2JTMzxwAS\ntf5+2OH0SKBnXGPNBrWKAQCvBrWsP1ICZZHda/33cI52AMGhw+VNjNNmKFdCg2z1\nAg==\n=vTT4\n-----END PGP PRIVATE KEY BLOCK-----\n",
  "pgpSigned":"-----BEGIN PGP MESSAGE-----\n\nyMCaATvCy8zAwdg/90LjgUYDUYbTQqUM2ZJz2TJSc3LyFcrzi3JSuA4dKGZhYORg\nkGVlAkmJKbJwBThesOKzX7RtlvAcuFYuTgEYm12eg2FVtKhkWfDHHwuEhH62tkRO\nPB5+PFpAbsr1W0GttvEsTbo2Gx0PyKvP9xaYvSLocnmEbgO32W5ppnXrd5gKtt5f\nWdyhcn/zB862kolTdaOVzBbrPnL/IBb3P6L1vfxR165vKqcWuSfPulkSJGo3qz/7\np92Smpw8waO2R/+eat/otv5M7utzznH1KVcCdf/lZ2657XD0i4oKi+baCdP+cYWd\nbru8tPmU7bRe+QfPb3+1cLU4lVp/2s+u8EvsJa5+DoO8FN2g5GPOn4TbHO4c9HeR\ntO5ie5InIe6a0atoUug6s/vcngWfYoWrz62YWyUw+d7t5CedHL6JsUfjU/grz7s+\ndP2xMcL+KWvnK9MPAA==\n=WrJ7\n-----END PGP MESSAGE-----\n",
  "pgpRev":"-----BEGIN PGP SIGNATURE-----\n\nwsCBBCABCAArBQJrGZ0HDR0CbG9zdCBsYXB0b3AWIQQKUEHQOg4/oraaE5yPndCB\nwIEwFQAKCRCPndCBwIEwFdy9B/0eCiOB0vrBPHSjE1U0/WsUgUg0078axbqh2Ddn\nPTTPby++MIy7L1yTQSGmUVIyCoGqffK5wFku8a10Dk6BOLiHH5Ae8LfH+vuR6P52\nEj7fTSsQ8THqsLjfh9qLELq0rGb0VUw91EWDby8tLpr/gk5725EG926HfLSc32Vz\nycxi/BpuWs0NiQRJVJ68Nnmg8meCBKPmTxZfSB6Z6kBTPcOwQUHNc1DVGOlPNFQN\nwLrs9x7DjHqVDyGm6srXrgoPMhWizscpR6SX51IJncd9Y+vtXJ3vATQ/hwgUBmnR\n0fskFW8kW1D7fcoR1hrDcBdd3XWqZ5vuoepTLAWdfDLHsFup\n=kRaV\n-----END PGP SIGNATURE-----\n",
  "pgpEncSym":"-----BEGIN PGP MESSAGE-----\n\nwy4ECQMIHDAXQeUquHH/9sl5C9aFcRG3p+JZTExIK40gNkjH8KKYCCsL26zrrbh3\n0j0B3bEUPIHUz8KlFBcZJY6BHxDoqmn8F7oFdkKp9lJRqvzK37BEZX1wAC8SDsD+\ncsikhOQzM4dGNpyh1Dd3\n=4ixB\n-----END PGP MESSAGE-----\n",
  "pgpEncRsa":"-----BEGIN PGP MESSAGE-----\n\nwcBMA54ZOrgKZCFUAQf/U2FexkU3nvpLCrcqVS4iNnv6fYJA1bOn5sT1xaH/K/uX\nZykK22TZZafE2NpPGeux8gPodAWrEJMBWboOYYddDNkWtUclxOTEGTrGSNaQ+Qig\nyhGS6utnzHl5vMV7NPnwGmGN1RTbcWEUv6eUNz1M8XYZJqareOEBLOtByt3HTeqO\niqTGWQWFGOinCBb3hgfDmO8BqMfkTKG4AviWSi0GpI1diLT0+aVslt8ifWEzhHba\nM8AouHrrw77zG6yeLGJyPELbzQoDnUAvo39ohrdQwLrD5P9nbtOBzR0Z1Ixe3Zh+\nFQmkj9n6uJw5ufCXIxl/4chdUW27y1v101zWN8+ldtJBARfKoKLYjU/BWvmEG5us\nN6Vid6DoXycN2XFAv2boEcuUeQXBfN9ql7nuQE7SSFgWKlNzk5b9/J2kKMglqfX+\nzTw=\n=gTDl\n-----END PGP MESSAGE-----\n",
  "pgpV6Pub":"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nxioGaxmdLBsAAAAgGeZQtrmD/RYmAiLAS2h2VQ1JmJsN7DF5RTAMIeV7DNzC\nrQYfGwoAAAA+BYJrGZ0sAwsJBwUVCggODAQWAAIBApsDAh4BIqEGHdJ6KwwB\natyVWbt0OMQci6X7nmv0E1dyU3Q2MPhueW0AAAAABA8gckA4vqX1UyMiFtJG\nfirC7sG84tdtfHrFNixQhEJ+NWx6LeGG8UG6/Zu5HJsmdfqe2nO/i05CZVUW\nFJKcjwmf7wyCKeubhGPiwzgz2n/v27RBHK1iv+Y1MzASiP4rRggOzRpEYXZl\nIFY2IDxkYXZlQGV4YW1wbGUuY29tPsKbBhMbCgAAACwFgmsZnSwCGQEioQYd\n0norDAFq3JVZu3Q4xByLpfuea/QTV3JTdDYw+G55bQAAAADJ1yAqLkGWDwOB\nQ4sOiI3goMKn1+o/5Cv/pXzkAWI+Zx9Uo3Cm9Gnh3MypmYtDhS2C/DBio8uF\nW+0DGooJXaMjV096nFL0maGWcsE/f6mEjJEtcqdGvUWbVAAbF5tsp4FpcgLO\nKgZrGZ0sGQAAACBY166huy1WVzqoyP6bap11xW5uUNRhCYAsshF5v2QRQsKb\nBhgbCgAAACwFgmsZnSwCmwwioQYd0norDAFq3JVZu3Q4xByLpfuea/QTV3JT\ndDYw+G55bQAAAAA8uyCbcphumrHF6UwJHtbFXN3uZomxS9R29wnxhR9PmeU2\n6RWj9l/iYdvczB3vlam7uGE2TAWzGRPRIcx/mwPn5mKDkZlROsV24cCTCp39\nMv7eICqfEO5mkNjQFt454r234A8=\n-----END PGP PUBLIC KEY BLOCK-----\n",
  "pgpClear6":"-----BEGIN PGP SIGNED MESSAGE-----\n\ncleartext body\r\n- -- dash line\n-----BEGIN PGP SIGNATURE-----\n\nwpgGARsKAAAAKQWCaxmdLCKhBh3SeisMAWrclVm7dDjEHIul+55r9BNXclN0\nNjD4bnltAAAAACDDIME6WZihD/J7vvX3k0dL0VVGN++H1W6NF27hieFcCdOM\nDtd4Y9l3NYXvqZmaVBypxzljiN6r3uOxtdXAwkRS2xZddeZbrIvF9fpjm2YM\n3fQkcShRa9Mc5ycFFd9tV/+uAQ==\n-----END PGP SIGNATURE-----\n",
  "pgpEnc6":"-----BEGIN PGP MESSAGE-----\n\nwVQDnfqqot3ySS0ZOdmShQ3TXAtClCOXVx+Oj/GYBgKO6wjKujQgCad4mxAp\nCVznLj1wi/B0Z1GCQdhwUx/qIU9pRaRbRfVV95vbocKkvqdjgcIY1b7SRQFX\ncVAYroRWPzNAkkKsEtp2+medBAAmrlPM1foEiiEP/73ROn01VZp/CWzF1m9f\nk5Ki/WIfa9C5LoqASQ8JSVBu07EcBg==\n=8vUh\n-----END PGP MESSAGE-----\n",
  "pgpSymArgon2":"w1UGIwkDFAQ1RFp/UuaaC1dRNJAG+9v7AwQQ2lvhb4Vs6ZBQ7OCduUuvM2yGmwNKNOniuiH7VMKY7UncGfjegCTEPA79w6O6dJ8DWi22nSwS5dQ3OVxb0lQCCQMMk73TLQe8HLXfegWXfppqcjk1kU7XtGrwAMQteNfsvVZYmYr/PZqo/IG5sJGzvPxGh8mqoHt4fFkS38yrM3iKQkKcd6/ehdQTZtTFFzLAKq0=",
  "pgpV4Sec":"-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nxYYEaxmdLBYJKwYBBAHaRw8BAQdADsQJmPJcncpXTl136aBeTuYhA0EizyVT\nz0trRDx6KAn+CQMI22JYMbza5qLgks6ZINgCHbt5lISIM1r39b+5Ibf5rRJ3\nILJU7pzaLDs4EJnF+Di/aNcbNbeMPQEhKg72/06PaRxd0oWYouoiVFb6hfU+\nXc0HRXJpbiBWNMLAEwQTFgoAhQWCaxmdLAMLCQcJEJUqiGRR06o4RRQAAAAA\nABwAIHNhbHRAbm90YXRpb25zLm9wZW5wZ3Bqcy5vcmfH1NfhQd/KIv4tGEg1\ncXaDoBqzB4RUKdE2CYELw5e9PQUVCggODAQWAAIBAhkBApsDAh4BFiEEDZyG\nJAcwSm7wpouglSqIZFHTqjgAAAR/AQDXpKV6pRR9jCxZANGJAA5aduu1+dQJ\n//IhrPV1cHGv/wEA6QNana2YUkw/QRmg6zRZxvp05n/I0J3wmYMZHRzeKQLH\niwRrGZ0sEgorBgEEAZdVAQUBAQdAKkDa/tkx29jfYXtFMHZ88AMAT+i5vu1P\npIWeuMgplAADAQgH/gkDCGHFIfvGk0Sd4PWca2IqdwThoRZJHkMxBQ+c7dMX\n0K12vCYtU/2MaZEN9/DvCb9stDqK4xR/ZWNqhDM5/rTooVBTFx27FXVE0p+/\nLn6IetfCvgQYFgoAcAWCaxmdLAkQlSqIZFHTqjhFFAAAAAAAHAAgc2FsdEBu\nb3RhdGlvbnMub3BlbnBncGpzLm9yZ56zSxWoerbJXZfElE4nG3pqhTxYkygk\nAkL+Bei5aOOIApsMFiEEDZyGJAcwSm7wpouglSqIZFHTqjgAACEzAQDfs81B\nS0F/vxTzCBV1/dN1KcWxs6R5ZA+f9IFpY8j4fgD+IBR84P6C47Hkv2JX40ha\n/eIAJCO6oxdVhhOmA3zw1Qg=\n=Q0Rb\n-----END PGP PRIVATE KEY BLOCK-----\n",
  "ageX":"YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IFgyNTUxOSB1S3VQOTNLS3c3eWtERGZvZ1lvb0NnSE5hSnQzU3Q5QndCOHc2MlZ3Y0RzCms3RnVNY1lOaFBTM0FvVFBOU1R5SjI1dEJBRjFZazdsMloxWXo1dk9aVVUKLS0tIFh4WlB3N0UxdU5OSGJpdDVZMUtKYzlUVVNuWXhQN0lsMXcwRVVvZTcyRmcK4i/HyXOjuiPTEY6XnKzfGGKfNnhJRofH3zZjhrG5iMy087siNlhau7Zh",
  "agePw":"YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IHNjcnlwdCBhYzFGb09PL3k2K3dyN3lZeUVKVURBIDE4CnVEWHFmVVV1aWthcDFWaEVsNWdJSms0RjV1cm9CODN5RTNHdFNFZitRR1EKLS0tIHpDbTVoazFKaHllSm1UYkpIWlBCWFhQSi9pais3SE1UOUM0QWo1VXo3WWcKAlh94xoaoZ/2VjfGoN+s1dasUf+TwY6e/ASSRr1KVoYalASO2H3A",
  "ageSsh":"YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IHNzaC1lZDI1NTE5IGhMZzR4USAraHh3bmkzenExTXprSDN2YUg4c0RGSEJiSFF0aWpvakM4dEVSM0pZV1VrCnpZOU1nMURLNnYyOXJsbm81c1N1S295bTFUc0s5YSs0Qk5YRTN1cGs5ZWcKLS0tIG5LWU1FdS9xeTVDanhVcFdOSmx4YXFNaGxOMFhNWEs5aWp5NldoTml1TjQKb4jNsDEfcJ3/V+hXJ4BwvysdRKWzxOSxi5NENVA0BObXOFQ=",
  "msPub":"untrusted comment: minisign public key 6F790C1D6FF6CEEA\nRWRveQwdb/bO6tE02tPy+XRITbaPTPBbU4JcJwaAhiIaNQ25wNRLepeR",
  "msSig":"untrusted comment: signature from minisign secret key\nRURveQwdb/bO6uIDf1WtTd2ECiORzlz0iG7FgbmGGH/O5LahjqT2hv3tEByL73+q/yMPjohHv20xMZsrAScn1AUrmdY69IHzCAQ=\ntrusted comment: timestamp:1700000000\tfile:ms.msg\n5aJW7poihYQtf6yTNAtFEr4aFIDiIm1Ho1+N4EtNMt6C+lyeH3P/JLtYMDUNtTshP/JlVldfSb+aWUUzcK+1Ag==",
  "msLegacy":"untrusted comment: signature from minisign secret key\nRWRveQwdb/bO6ryBkC5Y1HxV3CcbgWEIzko75AE5wq8Rnc9i909oTlSPUHX9fMhJOBu4CnyVID9kq5W5eAbqE52ZhEE7jnX+sQk=\ntrusted comment: legacy\nKA/4sCaeP44KGA8LqTTTwdDZyF7eTbyDC2cfc6OSssi2ZSZk2dx5Tgc/LShMzPwnFohP7iHNzFoPNQyvW6JLCw==",
  "msMsg":"minisign message\n",
  "msPlain":"untrusted comment: minisign secret key\nRWQAAEIyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAb3kMHW/2zurtxdGnM+o7BpbUQrsRQ/aViyDE5eZ76JOaWUcHWdNIHtE02tPy+XRITbaPTPBbU4JcJwaAhiIaNQ25wNRLepeRW5GC2B0oRU+CFj9izw3qvVg7lmMOxSUOK9T09GXOqF0=",
  "msEnc":"untrusted comment: minisign encrypted secret key\nRWRTY0IyLcOn2GNysS+xGujEDhgY5nCghe/Akub0kd8ytsac7SkAAAACAAAAAAAAAEAAAAAAwsHlK7BFqQIIXKK44BGAM97/vKHACKOJwDosfdj26oqp6vz2VK7oebKsPJrffgS/vG3NYEhnIm8O+/OCPQfrDShiYqEMD9tcEgtdCLtyplg1j3rJQr4jmrB+4GNQJOhZ6aEBhpiCh1I=",
  "sfPub":"untrusted comment: signify public key\nRWQxZ6yhYW5emxmzqzLm+lCymHLL61pXP3n8T+akV+dlJYiTE4Tjr+HE\n",
  "sfSig":"untrusted comment: verify with sf.pub\nRWQxZ6yhYW5em+lLMrCIIuKmXBNrvJoSkb5UMT4eSVaJ+9eDEIy4JmcNDOfoDUMrtaB9yk10OkCRki081QCHFeMPBxktPizRnAo=\n",
  "sfMsg":"signify message\n",
  "sfSec":"untrusted comment: signify secret key\nRWRCSwAAACp95bz3gk+IwLIB4ijqkYtyWqhdfsjNRIwxZ6yhYW5em2312UieedMePPkBR85irznO6u2aaMTFSoS/3fl4fxzLGbOrMub6ULKYcsvrWlc/efxP5qRX52UliJMThOOv4cQ=\n"};
const V6_FPR = "1DD27A2B0C016ADC9559BB7438C41C8BA5FB9E6BF413577253743630F86E796D"; // openpgp.js getFingerprint()
const SF_KEYNUM = "3167aca1616e5e9b"; // keynum written by the fixture generator
const sum = (r) => Object.fromEntries(r.summary.map((x) => [x.label, x.value]));
const find = (n, k) => { const s = [n]; while (s.length) { const x = s.shift(); if (x.key === k) return x; for (const c of x.children || []) s.push(c); } return null; };
const te = new TextEncoder();

export async function run(t) {
  const S = await import('../../src/lib/viewers/ssh.js');
  const P = await import('../../src/lib/viewers/pgpPackets.js');
  const SF = await import('../../src/lib/viewers/signFiles.js');
  const TR = await import('../../src/lib/viewers/tree.js');
  const V = (mod, id) => mod.VIEWERS.find((v) => v.id === id);
  const parse = (mod, id, text, opts = {}) => V(mod, id).parse(te.encode(text), text, { now: 1796900000, ...opts });
  const op = (mod, id) => mod.OPS.find((o) => o.id === id).func;

  // ---- SSH public keys: expected values from ssh-keygen -l and -l -E md5
  const KEYS = [
    ['rsaPub', '2048 SHA256:YufEew/CSV/D1k6OuMrlq01ptkesM75HW5WYDWhykec rsa@test (RSA)', 'MD5:a5:fe:47:57:24:b1:4d:74:ef:07:68:06:db:13:5c:e1'],
    ['edPub', '256 SHA256:GIu1V0hYYfJsY/RTGH7VZ9k+QgZWktqFIiGKfIhMyVc ed@test (ED25519)', 'MD5:f7:67:5d:ee:cd:73:b1:9b:48:88:1c:48:fd:83:a0:15'],
    ['ec256Pub', '256 SHA256:Vi62Dd3LAQDR8FdPbJDVmjNfXX9ZsTRFIZZMQTpSnpU ec256 (ECDSA)', 'MD5:74:11:33:d7:0f:b7:8a:76:b8:83:6b:a0:80:63:2c:a2'],
    ['ec384Pub', '384 SHA256:6E1hD7A6jFUc/qlVCynLywsskAXuzNoEdcxUhUFqstg ec384 (ECDSA)', 'MD5:da:01:b8:95:e6:07:e8:33:dd:c6:0e:b0:76:88:8d:a8'],
    ['ec521Pub', '521 SHA256:bAKuBgLus9xcJIQ0RbG9NcA/bTpUBX8WH6xH8+aZKhQ ec521 (ECDSA)', 'MD5:e2:0b:88:21:48:ce:c2:70:6b:30:c7:45:9f:f8:27:d9'],
    ['edCert', '256 SHA256:GIu1V0hYYfJsY/RTGH7VZ9k+QgZWktqFIiGKfIhMyVc ed@test (ED25519-CERT)', 'MD5:f7:67:5d:ee:cd:73:b1:9b:48:88:1c:48:fd:83:a0:15'],
    ['ec256Cert', '256 SHA256:Vi62Dd3LAQDR8FdPbJDVmjNfXX9ZsTRFIZZMQTpSnpU ec256 (ECDSA-CERT)', 'MD5:74:11:33:d7:0f:b7:8a:76:b8:83:6b:a0:80:63:2c:a2'],
    ['rsaCert', '2048 SHA256:YufEew/CSV/D1k6OuMrlq01ptkesM75HW5WYDWhykec rsa@test (RSA-CERT)', 'MD5:a5:fe:47:57:24:b1:4d:74:ef:07:68:06:db:13:5c:e1'],
  ];
  for (const [k, fp, md] of KEYS) {
    const r = await parse(S, 'ssh-key', F[k]);
    const s = sum(r);
    t.eq('ssh fingerprint ' + k, s.Fingerprint, fp);
    t.eq('ssh md5 ' + k, s.MD5, md);
  }
  t.eq('ssh detect pub', V(S, 'ssh-key').detect(te.encode(F.edPub), F.edPub), 0.95);
  t.eq('ssh detect cert', V(S, 'ssh-cert').detect(te.encode(F.edCert), F.edCert), 0.98);
  {
    const r = await parse(S, 'ssh-key', F.edRfc);
    t.eq('rfc4716 fingerprint', sum(r).Fingerprint.split(' ')[1], 'SHA256:GIu1V0hYYfJsY/RTGH7VZ9k+QgZWktqFIiGKfIhMyVc');
  }
  // ---- certificates: ssh-keygen -L
  {
    const r = await parse(S, 'ssh-cert', F.edCert);
    const s = sum(r);
    t.eq('cert type', s['Certificate type'], 'user certificate');
    t.eq('cert key id', s['Key id'], '"user-id-1"');
    t.eq('cert serial', s.Serial, '42');
    t.eq('cert principals', s.Principals, 'alice, bob');
    // -V 20250101:20300101 interpreted in CET by ssh-keygen
    t.eq('cert validity', s.Valid, 'from 2024-12-31T23:00:00Z to 2029-12-31T23:00:00Z');
    t.eq('cert CA', s['Signing CA'], 'ED25519 SHA256:EdxJJF8CS2NRJjBEAE7oK7QygR3Ak9Oi0MOFunT+4JA (using ssh-ed25519)');
    t.eq('cert sig ed25519', s.Signature, 'valid (Ed25519)');
    const co = find(r.tree, 'critical options');
    t.eq('cert critical', co.children.map((c) => c.key + '=' + c.value).join(','), 'force-command=/bin/date,source-address=10.0.0.0/8');
    t.eq('cert extensions', find(r.tree, 'extensions').children.map((c) => c.key).join(','), 'permit-X11-forwarding,permit-agent-forwarding,permit-port-forwarding,permit-pty,permit-user-rc');
    t.eq('cert sig rsa-sha2-512', sum(await parse(S, 'ssh-cert', F.ec256Cert)).Signature, 'valid (RSA PKCS#1 v1.5 / SHA512)');
    t.eq('cert sig ecdsa', sum(await parse(S, 'ssh-cert', F.rsaCert)).Signature, 'valid (ECDSA P-256 / SHA-256)');
    // tamper: flip a byte of the key id inside the blob -> signature must fail
    const parts = F.edCert.split(' ');
    const blob = Buffer.from(parts[1], 'base64');
    const i = blob.indexOf(Buffer.from('user-id-1'));
    blob[i] ^= 1;
    const tampered = parts[0] + ' ' + blob.toString('base64');
    const rt = await parse(S, 'ssh-cert', tampered);
    t.has('cert tampered invalid', sum(rt).Signature, 'INVALID');
    t.ok('cert tampered finding', rt.findings.some((f) => f.severity === 'high' && /does not verify/.test(f.title)));
    // truncated blob -> partial tree + precise error
    const trunc = parts[0] + ' ' + Buffer.from(parts[1], 'base64').subarray(0, 120).toString('base64');
    const rtr = await parse(S, 'ssh-cert', trunc);
    t.has('cert truncated warning', rtr.warnings.join('\n'), /truncated .* at offset \d+/);
    t.ok('cert truncated partial', !!find(rtr.tree, 'nonce'));
  }
  // ---- private keys
  {
    const r = await parse(S, 'openssh-private-key', F.edPriv);
    let s = sum(r);
    t.eq('priv ed cipher', s.Cipher, 'none (not encrypted)');
    t.eq('priv ed fp', s.Fingerprint, '256 SHA256:GIu1V0hYYfJsY/RTGH7VZ9k+QgZWktqFIiGKfIhMyVc (ED25519)');
    t.eq('priv ed comment', s.Comment, 'ed@test');
    t.eq('priv ed checkint', s['Check-int'], 'match');
    t.ok('priv ed unencrypted finding', r.findings.some((f) => /not passphrase-protected/.test(f.title)));
    // the decoded binary (unwrapped PEM) gives exact ranges
    const bin = Buffer.from(F.edPriv.replace(/-----[^-]+-----/g, '').replace(/\s+/g, ''), 'base64');
    const rb = await V(S, 'openssh-private-key').parse(new Uint8Array(bin), null, {});
    t.eq('priv binary magic range', JSON.stringify(find(rb.tree, 'magic').raw), JSON.stringify({ offset: 0, length: 15 }));
    s = sum(await parse(S, 'openssh-private-key', F.edEnc));
    t.eq('priv enc cipher', s.Cipher, 'aes256-ctr');
    t.eq('priv enc kdf', s.KDF, 'bcrypt, 16 rounds, 16-byte salt');
    t.eq('priv enc fp', s.Fingerprint, '256 SHA256:687srgxieKs0r7Y+FCG7jjWw7/G44+jiieu4jjVrKsk (ED25519)');
    t.eq('priv ec384 fp', sum(await parse(S, 'openssh-private-key', F.ec384Priv)).Fingerprint, '384 SHA256:6E1hD7A6jFUc/qlVCynLywsskAXuzNoEdcxUhUFqstg (ECDSA)');
    t.eq('pem rsa fp', sum(await parse(S, 'openssh-private-key', F.rsaPem)).Fingerprint, '1024 SHA256:t23i/wRBWXb/EQbYb/kt/ZnC5cPFLk1eT4rP65rohZI (RSA)');
    t.eq('pem ec explicit fp', sum(await parse(S, 'openssh-private-key', F.ecPem)).Fingerprint, '256 SHA256:q1no5dgz4UgnNts+UEqha6GKF6sxRzTro5PDpEwDHIE (ECDSA)');
    const re = await parse(S, 'openssh-private-key', F.rsaPemEnc);
    t.has('pem enc dek', sum(re).Encryption, /^AES-128-CBC, IV [0-9A-F]{32}$/);
    t.ok('pem enc weak finding', re.findings.some((f) => /legacy PEM/i.test(f.title)));
    // truncated binary
    const rt = await V(S, 'openssh-private-key').parse(new Uint8Array(bin.subarray(0, 60)), null, {});
    t.has('priv truncated', rt.warnings.join('\n'), /Truncated or malformed: truncated .* at offset \d+/);
    t.ok('priv truncated partial', !!find(rt.tree, 'cipher'));
  }
  // ---- known_hosts: ssh-keygen -F results
  {
    const r = await parse(S, 'known-hosts', F.khh, { host: 'host.example.com' });
    t.eq('known_hosts check host', sum(r)['Host check'], 'host.example.com: line 1 ssh-ed25519; line 4 @cert-authority ssh-ed25519');
    const r2 = await parse(S, 'known-hosts', F.khh, { host: 'git.example.org:2222' });
    t.eq('known_hosts check port', sum(r2)['Host check'], '[git.example.org]:2222: line 3 ecdsa-sha2-nistp256');
    const r3 = await parse(S, 'known-hosts', F.khh, { host: '10.1.2.3' });
    t.eq('known_hosts check ip', sum(r3)['Host check'], '10.1.2.3: line 2 ssh-ed25519');
    t.eq('known_hosts hashed', sum(r).Hashed, '3 of 5');
    t.eq('known_hosts detect', V(S, 'known-hosts').detect(te.encode(F.khh), F.khh), 0.95);
    const txt = await op(S, 'ssh_known_hosts_inspect')(F.khh, 'host.example.com');
    t.has('known_hosts op', txt, 'line 4 @cert-authority');
  }
  // ---- authorized_keys
  {
    const r = await parse(S, 'authorized-keys', F.ak, { now: 1796900000 });
    t.eq('ak keys', sum(r).Keys, '3');
    t.ok('ak environment high', r.findings.some((f) => f.severity === 'high' && /environment/.test(f.title)));
    t.ok('ak cert-authority', r.findings.some((f) => /cert-authority/.test(f.title)));
    t.ok('ak unrestricted line 2', r.findings.some((f) => /Unrestricted key on line 2/.test(f.title)));
    t.ok('ak expired', r.findings.some((f) => /Expired key on line 1/.test(f.title)));
    t.eq('ak quoted option', find(r.tree, 'command').value, '/usr/bin/rsync --server $SSH_ORIGINAL_COMMAND');
    t.eq('ak detect', V(S, 'authorized-keys').detect(te.encode(F.ak), F.ak), 0.93);
  }

  // ---- OpenPGP: expected values from gpg --with-colons --show-keys and gpg --list-packets
  {
    const r = await parse(P, 'openpgp', F.pgpRsaSecEnc);
    const s = sum(r);
    t.eq('pgp rsa fpr', s.Fingerprint, '0A5041D03A0E3FA2B69A139C8F9DD081C0813015');
    t.eq('pgp rsa keyid', s['Key id'], '8F9DD081C0813015');
    t.eq('pgp rsa created', s.Created, '2026-12-09T18:25:05Z');
    t.eq('pgp rsa expires', s.Expires, '2027-12-09T18:25:05Z');
    t.has('pgp rsa sub', s.Subkeys, '9E193AB80A642154 RSA (encrypt or sign) 2048');
    t.eq('pgp rsa uid', s['User IDs'], 'Alice RSA (test) <alice@example.com>');
    t.has('pgp armor crc', s.Armor, 'CRC24 valid');
    t.eq('pgp s2k count', find(r.tree, 'count').note, '65011712 bytes hashed');
    t.eq('pgp s2k salt', find(r.tree, 'salt').value, '20599f0ab4ebc035');
    const ec = sum(await parse(P, 'openpgp', F.pgpEcPub));
    t.eq('pgp ecdsa fpr', ec.Fingerprint, '1A9782DB62C53ED248B683A009A89633D81692E3');
    t.eq('pgp ecdsa key', ec['Primary key'], 'ECDSA 256 bits NIST P-256, v4');
    t.has('pgp ecdh sub', ec.Subkeys, '76AAF5F077713BFE ECDH 256');
    const ed = sum(await parse(P, 'openpgp', F.pgpEdSecEnc));
    t.eq('pgp eddsa fpr', ed.Fingerprint, 'A05C6A3D4C62B0E8FA5148D492E27BD1FFA49C78');
    t.has('pgp cv25519 sub', ed.Subkeys, '0C5372AD3BAF6C3D ECDH 255');
    const rv = await parse(P, 'openpgp', F.pgpRev);
    t.eq('pgp rev type', find(rv.tree, 'type').note, 'key revocation');
    t.eq('pgp rev reason', find(rv.tree, 'Reason for Revocation').value, '2: key material has been compromised');
    t.eq('pgp rev text', find(rv.tree, 'reason text').value, 'lost laptop');
    t.eq('pgp rev left16', find(rv.tree, 'hash left 16 bits').value, 'dcbd');
    t.ok('pgp rev finding', rv.findings.some((f) => f.severity === 'high' && /key revocation/.test(f.title)));
    const sg = await parse(P, 'openpgp', F.pgpSigned);
    t.eq('pgp compressed algo', find(sg.tree, 'algorithm').note, 'ZIP (raw DEFLATE)');
    const dp = find(sg.tree, 'decompressed packets');
    t.eq('pgp decompressed tags', dp.children.map((c) => c.type).join(','), 'tag 4,tag 11,tag 2');
    t.eq('pgp literal date', find(sg.tree, 'date').value, '1796840710');
    t.eq('pgp literal data', find(sg.tree, 'data').value, 'hello world\n');
    t.eq('pgp onepass keyid', find(sg.tree, 'key id').value, '8F9DD081C0813015');
    const es = await parse(P, 'openpgp', F.pgpEncSym);
    t.eq('pgp skesk s2k', find(es.tree, 'S2K').note, 'iterated and salted, SHA-256, 65011712 bytes hashed');
    t.eq('pgp skesk salt', find(es.tree, 'salt').value, '1c301741e52ab871');
    const er = await parse(P, 'openpgp', F.pgpEncRsa);
    t.eq('pgp pkesk keyid', find(er.tree, 'recipient key id').value, '9E193AB80A642154');
    // v6 values from openpgp.js (gpg 2.4 does not read v6)
    const v6 = await parse(P, 'openpgp', F.pgpV6Pub);
    t.ok('pgp v6 fpr length', /^[0-9A-F]{64}$/.test(sum(v6).Fingerprint));
    t.eq('pgp v6 keyid is fpr prefix', sum(v6)['Key id'], sum(v6).Fingerprint.slice(0, 16));
    t.has('pgp v6 key', sum(v6)['Primary key'], 'Ed25519 255 bits Ed25519, v6');
    t.eq('pgp v6 fpr ref', sum(v6).Fingerprint, V6_FPR);
    const cl = await parse(P, 'openpgp', F.pgpClear6);
    t.eq('pgp cleartext text', cl.embedded.find((e) => e.label === 'signed text').text, 'cleartext body\n-- dash line');
    t.has('pgp cleartext signer', sum(cl)['Signed by'], V6_FPR);
    t.ok('pgp v6 sig salt', !!find(cl.tree, 'salt'));
    const sy = await V(P, 'openpgp').parse(new Uint8Array(Buffer.from(F.pgpSymArgon2, 'base64')), null, {});
    t.eq('pgp argon2', find(sy.tree, 'S2K').note, 'Argon2, t=3, p=4, m=2^16 KiB');
    t.has('pgp seipd v2', sy.tree.children[1].note, 'v2, AES-256/GCM');
    t.eq('pgp binary offsets', JSON.stringify(sy.tree.children[1].raw), JSON.stringify({ offset: 87, length: 86 }));
    // CRC24 tamper -> high finding; truncation -> partial
    const bad = F.pgpEcPub.replace(/\n=([A-Za-z0-9+/]{4})\n/, (m, c) => '\n=' + (c[0] === 'A' ? 'B' : 'A') + c.slice(1) + '\n');
    const rb = await parse(P, 'openpgp', bad);
    t.ok('pgp crc mismatch', rb.findings.some((f) => /checksum mismatch/.test(f.title)));
    const bin = new Uint8Array(Buffer.from(F.pgpSymArgon2, 'base64')).subarray(0, 40);
    const rt = await V(P, 'openpgp').parse(bin, null, {});
    t.has('pgp truncated', rt.warnings.join('\n'), /truncated: \d+ bytes missing/);
    t.ok('pgp truncated partial', !!find(rt.tree, 'S2K'));
    t.eq('pgp crc24 vector', P.crc24(te.encode('123456789')).toString(16), '21cf02');
  }

  // ---- age (fixtures from the Python age library)
  {
    const r = await V(SF, 'age').parse(new Uint8Array(Buffer.from(F.ageX, 'base64')), null, {});
    t.eq('age x25519 recipients', sum(r).Recipients, 'X25519');
    t.eq('age payload', sum(r).Payload, '10 bytes plaintext in 1 chunk');
    t.eq('age mac', sum(r)['Header MAC'], 'present (32 bytes)');
    t.eq('age scrypt', sum(await V(SF, 'age').parse(new Uint8Array(Buffer.from(F.agePw, 'base64')), null, {})).Recipients, 'scrypt (log2 N 18)');
    t.eq('age ssh', sum(await V(SF, 'age').parse(new Uint8Array(Buffer.from(F.ageSsh, 'base64')), null, {})).Recipients, 'ssh-ed25519');
    const arm = '-----BEGIN AGE ENCRYPTED FILE-----\n' + F.ageX.match(/.{1,64}/g).join('\n') + '\n-----END AGE ENCRYPTED FILE-----\n';
    const txt = await op(SF, 'age_file_inspect')(arm);
    t.has('age armored op', txt, 'Payload:                 10 bytes plaintext in 1 chunk');
    const tr = await V(SF, 'age').parse(new Uint8Array(Buffer.from(F.ageX, 'base64')).subarray(0, 60), null, {});
    t.has('age truncated', tr.warnings.join('\n'), /truncated/);
  }
  // ---- minisign (py-minisign) and signify (format built per signify(1) with PyNaCl)
  {
    const v = await parse(SF, 'minisign', F.msSig, { publicKey: F.msPub, message: F.msMsg });
    t.eq('minisign sig valid', sum(v).Signature, 'valid');
    t.eq('minisign global valid', sum(v)['Global signature'], 'valid (trusted comment authentic)');
    t.eq('minisign trusted', sum(v)['Trusted comment'], 'timestamp:1700000000\tfile:ms.msg');
    t.eq('minisign legacy valid', sum(await parse(SF, 'minisign', F.msLegacy, { publicKey: F.msPub, message: F.msMsg })).Signature, 'valid');
    t.eq('minisign wrong msg', sum(await parse(SF, 'minisign', F.msSig, { publicKey: F.msPub, message: F.msMsg + 'x' })).Signature, 'INVALID');
    const tc = F.msSig.replace('timestamp:1700000000', 'timestamp:1700000001');
    t.eq('minisign tampered trusted comment', sum(await parse(SF, 'minisign', tc, { publicKey: F.msPub, message: F.msMsg }))['Global signature'], 'INVALID');
    t.eq('minisign plain key checksum', sum(await parse(SF, 'minisign', F.msPlain)).Checksum, 'valid');
    t.eq('minisign enc key', sum(await parse(SF, 'minisign', F.msEnc)).Protection, 'scrypt, opslimit 33554432, memlimit 1024 MiB');
    t.eq('signify valid', sum(await parse(SF, 'signify', F.sfSig, { publicKey: F.sfPub, message: F.sfMsg })).Signature, 'valid');
    t.eq('signify key id', sum(await parse(SF, 'signify', F.sfPub))['Key id'], SF_KEYNUM);
    t.eq('signify sec rounds', sum(await parse(SF, 'signify', F.sfSec)).Protection, 'bcrypt_pbkdf, 42 rounds');
    t.ok('detect minisign', V(SF, 'minisign').detect(null, F.msSig) > V(SF, 'signify').detect(null, F.msSig));
    t.ok('detect signify', V(SF, 'signify').detect(null, F.sfSig) > V(SF, 'minisign').detect(null, F.sfSig));
  }
  // ---- every OPS entry returns a string, never throws, on garbage
  for (const mod of [S, P, SF]) for (const o of mod.OPS) {
    const out = await o.func('zz not valid input \u0000 ' + 'A'.repeat(50));
    t.ok('op ' + o.id + ' garbage -> string', typeof out === 'string' && out.length > 0);
  }
  // ---- QA regressions
  // m10: ssh-keygen -s ca -I qa-root -n root,deploy (default extensions); severity of finding == node flag; root flagged
  const QA_CERT = "ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIOe1dp9yFHfQBKwaXKKEJsakuw/noD90Op6eo4922wI7AAAAIA8bnUuDAgjYG+jep2m39WoYEmFoZo0kGVduwSUYDwxcAAAAAAAAAAAAAAABAAAAB3FhLXJvb3QAAAASAAAABHJvb3QAAAAGZGVwbG95AAAAAGlVqvAAAAAA8qUVcAAAAAAAAACCAAAAFXBlcm1pdC1YMTEtZm9yd2FyZGluZwAAAAAAAAAXcGVybWl0LWFnZW50LWZvcndhcmRpbmcAAAAAAAAAFnBlcm1pdC1wb3J0LWZvcndhcmRpbmcAAAAAAAAACnBlcm1pdC1wdHkAAAAAAAAADnBlcm1pdC11c2VyLXJjAAAAAAAAAAAAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIMHWhBT/8L+71nPLHipd7NaYEJpIUiaif2XhBjEwm4gYAAAAUwAAAAtzc2gtZWQyNTUxOQAAAEBZLSFEyj0PRF7zfVYmTq9bDqpGPx9+0TvAixcY/hOy0m9lyV+VrQrBkVgkF3jXzyiqugs7Bxs/VP3O1MXfYNMD u";
  const qc = await parse(S, 'ssh-cert', QA_CERT);
  const agentF = qc.findings.find((f) => f.title === 'Extension permit-agent-forwarding');
  const agentN = find(qc.tree, 'permit-agent-forwarding');
  t.ok('m10 agent forwarding finding matches node flag', agentF && agentN && agentF.severity === agentN.flag, JSON.stringify([agentF, agentN && agentN.flag]));
  t.ok('m10 root principal flagged', qc.findings.some((f) => f.title === 'Privileged principal' && /root/.test(f.detail)));
  t.has('m10 signature valid', JSON.stringify(qc.summary), 'valid');
  // B1: OpenPGP compressed packet holding 64 MB of zeros -> stops at the cap with a HIGH finding
  const { deflateRawSync } = await import('zlib');
  const z = deflateRawSync(Buffer.alloc(64 << 20), { level: 9 });
  const body = Buffer.concat([Buffer.from([1]), z]);
  const hdr = Buffer.from([0xc8, 0xff, 0, 0, 0, 0]); hdr.writeUInt32BE(body.length, 2);
  const C = await import('../../src/lib/viewers/common.js');
  const budget = C.makeBudget({ maxLayerBytes: 4 << 20 });
  const t0 = Date.now();
  const pb = await V(P, 'openpgp').parse(new Uint8Array(Buffer.concat([hdr, body])), null, { budget });
  C.applyBudget(pb, budget, []);
  t.ok('B1 pgp bomb capped', pb.findings.some((f) => f.title === 'possible decompression bomb' && /decompression limit reached \(4\.0 MB, ratio \d+:1\)/.test(f.detail)), JSON.stringify(pb.findings.slice(0, 2)));
  t.ok('B1 pgp bomb fast', Date.now() - t0 < 5000, (Date.now() - t0) + ' ms');
  // detection: short random blobs (UUID, hashes) are not claimed as OpenPGP
  const R = await import('../../src/lib/viewers/registry.js');
  for (const hx of ['d1f6a8e2c9b04e7f8a3b5c6d7e8f9a0b', 'c3a1b2d4e5f60718293a4b5c6d7e8f90', 'a3616101616202616303']) {
    const d = await R.detectAll(hx);
    t.ok('pgp not claimed for ' + hx, !d.some((r) => r.viewer.id === 'openpgp' && r.confidence >= 0.5), d.slice(0, 2).map((r) => r.viewer.id + ':' + r.confidence).join(' '));
  }
  // m13: keyring with two primary keys (openpgp.js: Alice ed25519 + Bob RSA 2048), user IDs per primary, stream order
  const RING = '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';
  const rg = await V(P, 'openpgp').parse(new Uint8Array(Buffer.from(RING, 'base64')), null, {});
  const rs = sum(rg);
  t.has('m13 key 1 owns Alice', rs['Key 1'], /^D98D53C1B9438F7AE3B0B41F1E1561FD995671F3 .*Alice/);
  t.ok('m13 key 1 not Bob', !/Bob/.test(rs['Key 1']));
  t.has('m13 key 2 owns Bob', rs['Key 2'], /^370877324795B9C82B059B695529EE42A299708A .*Bob/);
  t.eq('m13 packets in stream order', rs.Packets, 'Public Key, User ID, Signature, Public Subkey, Signature, Public Key, User ID, Signature, Public Subkey, Signature');
  void TR;
}
