using Application.DTOs.Chat;
using Application.DTOs.Message;
using Application.DTOs.User;
using AutoMapper;
using ChatApp.Domain.Entities;
using ChatApp.Infrastructure.Identity;

namespace Application.MessageMapping
{
    public class MessageMapping : Profile
    {
        public MessageMapping()
        {
            CreateMap<MessageDto, Message>()
                .ForMember(x => x.ChatRoomId, y => y.MapFrom(t => Guid.Parse(t.ChatRoomId)))
                .ForMember(x => x.SenderId, y => y.MapFrom(t => Guid.Parse(t.SenderId)))
                .ForMember(x => x.ParentMessageId, y => y.MapFrom(t => !string.IsNullOrEmpty(t.ParentMessageId) ? Guid.Parse(t.ParentMessageId) : (Guid?)null))
                .ForMember(x => x.Content, y => y.MapFrom(t => t.Content))
                .ForMember(x => x.EditedAt, y => y.MapFrom(t => t.EditedAt))
                .ForMember(x => x.IsDeleted, y => y.MapFrom(t => t.IsDeleted))
                .ForMember(x => x.Type, y => y.MapFrom(t => t.Type))
                .ForMember(x => x.IsEdited, y => y.MapFrom(t => t.IsEdited))
                .ForMember(x => x.SentAt, y => y.MapFrom(t => t.SentAt))
                .ReverseMap()
                .ForMember(x => x.ChatRoomId, y => y.MapFrom(t => t.ChatRoomId.ToString()))
                .ForMember(x => x.SenderId, y => y.MapFrom(t => t.SenderId.ToString()))
                .ForMember(x => x.ParentMessageId, y => y.MapFrom(t => t.ParentMessageId.HasValue ? t.ParentMessageId.Value.ToString() : null));

            CreateMap<SendMessageDto, Message>()
                .ForMember(x => x.ChatRoomId, y => y.MapFrom(t => Guid.Parse(t.ChatRoomId)))
                .ForMember(x => x.SenderId, y => y.MapFrom(t => Guid.Parse(t.SenderId)))
                .ForMember(x => x.ParentMessageId, y => y.MapFrom(t => !string.IsNullOrEmpty(t.ParentMessageId) ? Guid.Parse(t.ParentMessageId) : (Guid?)null))
                .ForMember(x => x.Content, y => y.MapFrom(t => t.Content))
                .ForMember(x => x.Type, y => y.MapFrom(t => t.Type))
                .ForMember(x => x.SentAt, y => y.MapFrom(t => DateTime.UtcNow))
                .ForMember(x => x.IsEdited, y => y.MapFrom(t => false))
                .ForMember(x => x.IsDeleted, y => y.MapFrom(t => false))
                .ForMember(x => x.EditedAt, y => y.Ignore())
                .ForMember(x => x.DeletedAt, y => y.Ignore())
                .ForMember(x => x.Id, y => y.Ignore()) // Will be set manually
                .ReverseMap()
                .ForMember(x => x.ChatRoomId, y => y.MapFrom(t => t.ChatRoomId.ToString()))
                .ForMember(x => x.SenderId, y => y.MapFrom(t => t.SenderId.ToString()))
                .ForMember(x => x.ParentMessageId, y => y.MapFrom(t => t.ParentMessageId.HasValue ? t.ParentMessageId.Value.ToString() : null));
        }
    }
}
