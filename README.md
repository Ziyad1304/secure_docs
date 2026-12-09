# Secure Document Vault

A secure document vault where documents are private by default. Only the owner can share a document, and when the owner revokes access, the other person cannot open it anymore — even with the old link.

**Live Demo:** https://secure-docs-4c9r.onrender.com

## Features
- User signup / login
- Upload documents
- Documents are private by default
- Owner can share a document with another user
- Owner can revoke access anytime
- Revoked users are blocked immediately, even with old link
- Download only if you have access

## Tech Stack
- Node.js + Express
- SQLite (db.js)
- HTML / CSS / JS (public folder)
- Deployed on Render

## How to Run Locally
1. Clone the repo
   git clone https://github.com/Ziyad1304/secure_docs
2. Install dependencies
   npm install
3. Start server
   npm start
4. Open http://localhost:3000

## How Sharing & Revoke Works
1. User A uploads a document
2. User A shares it with User B
3. User B can now open / download it
4. User A clicks Revoke
5. User B is blocked immediately

## What is Not Finished Yet
- No password reset / forgot password yet
- No file preview for all file types
- No email notification when someone shares a document
- Core sharing, revoke and access control works

## Author
Shaik Ziyad
