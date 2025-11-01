using ChatApp.Domain.Entities;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Domain.Factories
{
    public static class ChatRoomFactory
    {
        public static ChatRoom CreatePrivateChatRoomFactory(Guid user1Id, Guid user2Id) =>
                new ChatRoom
       {
           Id = Guid.NewGuid(),
           IsGroup = false,
           CreatedAt = DateTime.UtcNow,
           Name = $"PrivateChat-{user1Id}-{user2Id}",
           UserChats = new List<UserChat>
           {
              new UserChat
              {
                            ChatRoomId = Guid.NewGuid(),
                            UserId = user1Id,
                            Role = ChatRole.Member,
                            JoinedAt = DateTime.UtcNow
              },
              new UserChat
              {
                    ChatRoomId = Guid.NewGuid(),
                    UserId = user2Id,
                    Role = ChatRole.Member,
                    JoinedAt = DateTime.UtcNow
              }   
           }
       };

        public static ChatRoom CreateGroupChat(Guid creatorId, IEnumerable<Guid> memberIds, string groupName,string description)
        {
            return new ChatRoom()
            {
                Id= Guid.NewGuid(),
                IsGroup = true,
                Name = groupName,
                Description = description,
                CreatedAt = DateTime.UtcNow,
                UserChats = memberIds.Select(id => new UserChat
                {
                    ChatRoomId = Guid.NewGuid(),
                    UserId = id,
                    Role = id == creatorId ? ChatRole.Admin : ChatRole.Member,
                    JoinedAt = DateTime.UtcNow,
                    IsAdmin = id == creatorId
                    
                }).ToList()
            };
        }
    }
}
