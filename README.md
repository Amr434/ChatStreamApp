# Stream Chat Room

A real-time chat application leveraging **SignalR**, **JWT authentication**, and **ASP.NET Core** for the backend, enabling streaming messaging, read receipts, and idempotent message delivery.  

---

## Table of Contents

1. [Project Overview](#project-overview)  
2. [Features](#features)  
3. [Architecture](#architecture)  
4. [Backend](#backend)  
5. [Frontend](#frontend)  
6. [Installation](#installation)  
7. [Usage](#usage)  
8. [Idempotency Handling](#idempotency-handling)  

---

## Project Overview

This project implements a **real-time streaming chat system** with the following capabilities:

- Real-time messaging with **SignalR Hub**  
- User authentication via **JWT tokens**  
- Idempotent message sending (prevents duplicates)  
- Read receipt tracking per user  
- Group-based chat rooms  
- Clean separation of **backend services** and **frontend UI**  

---

## Features

- **Streaming Messaging:** All messages require JWT authentication and are delivered in real-time.  
- **SignalR Integration:** Real-time message delivery and notifications.  
- **Idempotency:** ClientMessageId ensures messages are not sent twice.  
- **Read Receipts:** Users can mark messages as read; the system tracks per user.  
- **Chat Room Management:** Join and leave rooms dynamically.  
- **Extensible Architecture:** Services and Hubs are loosely coupled.  

---

## Architecture as small version
Frontend (HTML/JS)
│
▼
SignalR Hub (ChatHub) ──> MessageService ──> Repository/Database 
│
▼

- **Frontend:** Vanilla JS with SignalR client for sending/receiving messages.  
- **Backend Hub:** `ChatHub` handles `SendMessage`, `MarkMessageAsRead`, `JoinRoom`, and `LeaveRoom`.  
- **MessageService:** Contains all business logic, validations, idempotency, and database interactions.  

---

## Backend

-## Backend

- **Framework:** ASP.NET Core  
- **Hub:** `ChatHub.cs`  
  - `SendMessage(chatRoomId, senderId, messageText, clientMessageId)` — send a new message with idempotency  
  - `MarkMessageAsRead(messageId, userId, chatRoomId)` — mark a message as read  
  - `JoinRoom(chatRoomId)` / `LeaveRoom(chatRoomId)` — manage user presence in chat rooms  
- **Services:**  
  - `MessageService.cs` — handles message storage, validation, idempotency, and read receipts  
  - `ChatRoomService.cs` — handles chat room management:  
    - Create chat rooms  
    - Update chat room details  
    - Delete chat rooms  
    - Manage users in chat rooms  
- **Logging:** Logs all key operations for debugging, monitoring, and audit purposes  
- **Database Interaction:** All data operations go through repositories with proper validation and error handling


---

## Frontend

- HTML/CSS/JS with SignalR client  
- Handles:
  - Sending messages  
  - Displaying messages  
  - Automatic read marking  
  - Read receipt updates  

---

## Installation

1. Clone the repository:  
```bash
git clone https://github.com/Amr434/ChatStreamApp.git


