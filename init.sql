create table users (
    id integer generated always as identity primary key,
    login varchar(64) not null unique,
    password_hash text not null,
    password_version integer not null default 1,
    nickname varchar(64) not null,
    created_at timestamptz not null default current_timestamp,
    updated_at timestamptz not null default current_timestamp
);

create or replace function users_before_update()
returns trigger as $$
begin
    new.updated_at = current_timestamp;

    if new.password_hash is distinct from old.password_hash then
        new.password_version = old.password_version + 1;
    else
        new.password_version = old.password_version;
    end if;

    return new;
end;
$$ language plpgsql;

create trigger trg_users_before_update
before update on users
for each row execute function users_before_update();
