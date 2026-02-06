#!/bin/bash
# Создание namespace
kubectl create namespace traffic-control

# Создание сервисов
kubectl run front-end-app --image=nginx --labels role=front-end --expose --port 80 -n traffic-control
kubectl run back-end-api-app --image=nginx --labels role=back-end-api --expose --port 80 -n traffic-control
kubectl run admin-front-end-app --image=nginx --labels role=admin-front-end --expose --port 80 -n traffic-control
kubectl run admin-back-end-api-app --image=nginx --labels role=admin-back-end-api --expose --port 80 -n traffic-control

# Применение политик
kubectl apply -f non-admin-api-allow.yaml
kubectl apply -f admin-api-allow.yaml
kubectl apply -f deny-all.yaml