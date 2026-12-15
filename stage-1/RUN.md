# Stage 1 service

From the submission repository root, build and start the service:

```sh
docker build -t exposure-stage-1 ./stage-1
docker run --name exposure-stage-1 -e PORT=8000 -p 8000:8000 exposure-stage-1
```

The service is ready when `GET http://127.0.0.1:8000/health` returns HTTP 200. It uses only its image and does not require runtime network access.

To restart the same container while retaining its writable layer and service state, stop it with `Ctrl+C`, then run:

```sh
docker start -a exposure-stage-1
```

To remove the container after the check, stop it and run `docker rm exposure-stage-1`.
