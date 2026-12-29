def comment_on_post(post_id,comment_message,commented_by):
    save_comment()
def updated_comment(comment_id,updated_comment_text):
    save_updated()    

def delete_comment(comment_id):
    delete_comment_from_db()
    
