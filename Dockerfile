FROM golang:1.27.3-alpine AS builder

WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN go build -o auth .


FROM alpine:3.24

WORKDIR /app

COPY --from=builder /app/auth .

EXPOSE 7654

CMD ["./auth"]
