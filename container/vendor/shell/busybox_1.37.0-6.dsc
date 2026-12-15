-----BEGIN PGP SIGNED MESSAGE-----
Hash: SHA512

Format: 3.0 (quilt)
Source: busybox
Binary: busybox, busybox-static, busybox-udeb, busybox-syslogd, udhcpc, udhcpd
Architecture: any all
Version: 1:1.37.0-6
Maintainer: Debian Install System Team <debian-boot@lists.debian.org>
Uploaders:  Chris Boot <bootc@debian.org>, Christoph Biedl <debian.axhn@manchmal.in-ulm.de>, Michael Tokarev <mjt@tls.msk.ru>,
Homepage: http://www.busybox.net
Standards-Version: 4.6.2
Vcs-Browser: https://salsa.debian.org/installer-team/busybox
Vcs-Git: https://salsa.debian.org/installer-team/busybox.git
Build-Depends: debhelper-compat (= 13), zip <!nocheck>
Package-List:
 busybox deb utils optional arch=any
 busybox-static deb shells optional arch=any
 busybox-syslogd deb utils optional arch=all
 busybox-udeb udeb debian-installer optional arch=any
 udhcpc deb net optional arch=all
 udhcpd deb net optional arch=all
Checksums-Sha1:
 50efee4e4438b8aea90ea6895dac818d23125549 2565764 busybox_1.37.0.orig.tar.bz2
 afee994d7e50deddcae2e7de80b0bcb2595725b1 65032 busybox_1.37.0-6.debian.tar.xz
Checksums-Sha256:
 3311dff32e746499f4df0d5df04d7eb396382d7e108bb9250e7b519b837043a4 2565764 busybox_1.37.0.orig.tar.bz2
 10b2cd64b41c26ae134e1cd6135b68575bbe79356c20985f35e32f32a1746c34 65032 busybox_1.37.0-6.debian.tar.xz
Files:
 865b68ab41b923d9cdbebf3f2c8b04ec 2565764 busybox_1.37.0.orig.tar.bz2
 6f2ddd678ec8467bd3151ea6afb59245 65032 busybox_1.37.0-6.debian.tar.xz

-----BEGIN PGP SIGNATURE-----

iQIzBAEBCgAdFiEEZKoqtTHVaQM2a/75gqpKJDselHgFAmhEsIQACgkQgqpKJDse
lHiQnRAA0svXtf3wUqc1v6gE/gE6w9RZsG2oxnoP6G31d0hhESmmAIfleWeZ+LLs
7V16J1dP5VPzjgKAUGrEBnaUBwSUVHuES5vUUfAg+R1S7C73G7hGgt+Z2Nfcc+O/
0A/KMAPcAb/H+fc0wklLlLe1EmzwPRMilIPk86AFl+QKwh6wDUwaMutcP7+992qB
BvYG0KARHgAg29voau3K/u3bXOoz20Z6KjP5uTVV1Hnkdl7Aakh2vaqhBr4aoCMG
ZllFqnb9cTtX7COZxW1SOHU1sa0R270LiRfrv8ZL6Z8WcR98Z0/uj6BlOungGsO1
FVinEEcTUfxMs/R7n+nOrO051JYJUMMkMSFiKzbY0e0m98WdLpAU1rddaOXEgYyz
q+y5CtWhF2jglrJLWyz3Wg7dtLA+nc4Et61btLM8585sLGMfqLlBhIKYAUv6BNtF
JOwuqPnMN3MaeHvYqcG+FMMZ6zzGh5gRO5zQfYStKwfFZ+4uQYDk3kb2TYYROzSD
tQkdliE+Kt6AnvEdomx908iFJy1UPQTzkmQypQ2sozQKlhg2Fw+vNUhRNvAj1b5n
IQ9XoaSO5R/qLpHSUdqMpzkHIw/IKV5wZ4Dq05+YHMlqfbdm5cffFFXaBBZZ4bAI
Kwq2dobCa8mxFijKYygO5lGvwNA/DLPprrIs3r2G4a+gt67Cdso=
=/Apl
-----END PGP SIGNATURE-----
