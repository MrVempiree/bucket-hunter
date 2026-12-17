# Security Policy

## Authorised use

bucket-hunter is a defensive tool for verifying the exposure of cloud
storage you own or are explicitly authorised to test. It only issues
read-only HEAD/GET requests and never writes or deletes objects. Do not
use it against buckets or containers you do not own or lack permission
to test.

## Reporting a vulnerability in this tool

If you find a security issue in bucket-hunter itself (for example, a way
it could be made to issue a write request, or to leak credentials),
please report it privately to the maintainer, Lavish Gangwar, via
GitHub ([MrVempiree](https://github.com/MrVempiree)) rather than opening
a public issue with exploit details. Include the version, a description
of the issue, and steps to reproduce against storage you own.

Please allow reasonable time for a fix before public disclosure.
