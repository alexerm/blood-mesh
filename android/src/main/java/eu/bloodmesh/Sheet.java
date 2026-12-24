package eu.bloodmesh;

import android.app.*;
import android.content.Context;
import android.content.res.ColorStateList;
import android.graphics.*;
import android.graphics.drawable.*;
import android.view.*;
import android.widget.*;
import androidx.core.graphics.PathParser;
import java.util.function.Consumer;

final class Sheet extends Dialog {
    static final int INK=0xfffff8fa, SOFT=0xffc9bcc2, ROSE=0xffff899b, PANEL=0xff21191e;
    private final LinearLayout root, body, fixed;
    private boolean expanded;
    private Sheet previous;
    void expand(){expanded=true;}
    void replace(Sheet parent){
        previous=parent;
        parent.hide();
        show();
    }
    @Override public void dismiss(){
        super.dismiss();
        Activity a=getOwnerActivity();
        if(previous!=null && !a.isFinishing() && !a.isDestroyed()) previous.show();
        previous=null;
    }

    static int dp(Context c, int n) {
        return Math.round(c.getResources().getDisplayMetrics().density*n);
    }
    private int dp(int n) { return dp(getContext(),n); }

    static GradientDrawable surface(Context c,int fill,int radius) {
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(fill);
        bg.setCornerRadius(dp(c,radius));
        return bg;
    }
    static void touch(View v, int fill,int radius) {
        v.setBackground(new RippleDrawable(ColorStateList.valueOf(0x33ffffff),
                surface(v.getContext(),fill,radius),surface(v.getContext(),Color.WHITE,radius)));
    }

    static final class Mark extends Drawable {
        final Paint pen = new Paint(Paint.ANTI_ALIAS_FLAG);
        final Path path;
        final int side;
        Mark(Context c,String key,int tone,int size) {
            side=dp(c,size);
            pen.setStyle(Paint.Style.STROKE);
            pen.setStrokeWidth(1.75f);
            pen.setStrokeJoin(Paint.Join.ROUND);
            pen.setStrokeCap(Paint.Cap.ROUND);
            pen.setColor(tone);
            String d;
            switch(key) {
                case "qr": d="M3 9V4Q3 3 4 3H9V9ZM15 3H20Q21 3 21 4V9H15ZM3 15H9V21H4Q3 21 3 20ZM15 15H17V18H21V21M15 21H16M21 14V15"; break;
                case "image": d="M6 4H18Q21 4 21 7V17Q21 20 18 20H6Q3 20 3 17V7Q3 4 6 4ZM3 16L8 11L13 16L17 12L21 16M15 8H16"; break;
                case "ticket": d="M3 5H21V9C17 9 17 15 21 15V19H3V15C7 15 7 9 3 9ZM14 5V7M14 11V13M14 17V19"; break;
                case "close": d="M6 6L18 18M6 18L18 6"; break;
                case "settings": d="M3 7H6M12 7H21M3 17H12M18 17H21M6 7a3 3 0 1 0 6 0a3 3 0 1 0 -6 0M12 17a3 3 0 1 0 6 0a3 3 0 1 0 -6 0"; break;
                case "connection": case "stats": d="M2 12H7L10 4L14 20L17 12H22"; break;
                case "exit": d="M10 4H5Q3 4 3 6V18Q3 20 5 20H10M9 12H21M16 7L21 12L16 17"; break;
                case "apps": d="M3 3H10V10H3ZM14 3H21V10H14ZM3 14H10V21H3ZM14 14H21V21H14Z"; break;
                case "dns": d="M2 12H22M2 12a10 10 0 1 0 20 0a10 10 0 1 0 -20 0M12 2C6 7 6 17 12 22C18 17 18 7 12 2"; break;
                case "boot": d="M12 2V11M6 5A9 9 0 1 0 18 5"; break;
                case "tile": d="M12 4V20M4 12H20"; break;
                case "forget": d="M3 6H21M9 6V3H15V6M5 6L6 21H18L19 6M10 10V17M14 10V17"; break;
                case "check": d="M4 12L10 18L20 6"; break;
                case "phone": d="M7 2H17Q19 2 19 4V20Q19 22 17 22H7Q5 22 5 20V4Q5 2 7 2ZM11 18H13"; break;
                case "peer": d="M4 4H20Q22 4 22 6V15Q22 17 20 17H4Q2 17 2 15V6Q2 4 4 4ZM12 17V21M8 21H16"; break;
                default: d="M9 6L15 12L9 18";
            }
            path=PathParser.createPathFromPathData(d);
            setBounds(0,0,side,side);
        }
        public void draw(Canvas c) {
            c.save();
            c.translate(getBounds().left,getBounds().top);
            c.scale(getBounds().width()/24f,getBounds().height()/24f);
            c.drawPath(path,pen);
            c.restore();
        }
        public int getIntrinsicWidth(){return side;}
        public int getIntrinsicHeight(){return side;}
        public int getOpacity(){return PixelFormat.TRANSLUCENT;}
        public void setAlpha(int a){pen.setAlpha(a);}
        public void setColorFilter(ColorFilter f){pen.setColorFilter(f);}
    }

    private LinearLayout group(int axis) {
        LinearLayout l=new LinearLayout(getContext());
        l.setOrientation(axis);
        l.setGravity(Gravity.CENTER_VERTICAL);
        return l;
    }
    private TextView text(String label,int size,int weight,int color) {
        TextView t=new TextView(getContext());
        t.setText(label);
        t.setTextSize(size);
        t.setTypeface(Typeface.create(Typeface.DEFAULT,weight,false));
        t.setTextColor(color);
        t.setLetterSpacing(size>20 ? -.035f : -.01f);
        t.setIncludeFontPadding(false);
        return t;
    }
    private ImageView mark(String name,int color,int size) {
        ImageView v=new ImageView(getContext());
        v.setScaleType(ImageView.ScaleType.CENTER);
        v.setImageDrawable(new Mark(getContext(),name,color,size));
        return v;
    }
    Sheet(Activity a,String title) {
        super(a,android.R.style.Theme_Material_Dialog_NoActionBar);
        setOwnerActivity(a);
        setTitle(title);
        setCanceledOnTouchOutside(true);
        Window win=getWindow();
        win.setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
        win.setGravity(Gravity.BOTTOM);
        win.setDimAmount(.62f);
        win.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE);
        win.setWindowAnimations(android.R.style.Animation_InputMethod);
        root=group(LinearLayout.VERTICAL);
        root.setPadding(dp(22),dp(14),dp(22),dp(22));
        GradientDrawable bg=surface(a,PANEL,0);
        float r=dp(30);
        bg.setCornerRadii(new float[]{r,r,r,r,0,0,0,0});
        root.setBackground(bg);
        LinearLayout header=group(LinearLayout.HORIZONTAL);
        TextView heading=text(title,25,630,INK);
        heading.setAccessibilityHeading(true);
        header.addView(heading,new LinearLayout.LayoutParams(0,-2,1));
        ImageView close=mark("close",INK,20);
        close.setContentDescription("Close");
        touch(close,0x10ffffff,24);
        close.setOnClickListener(v->cancel());
        header.addView(close,dp(48),dp(48));
        root.addView(header,-1,-2);
        fixed=group(LinearLayout.VERTICAL);
        root.addView(fixed,-1,-2);
        ScrollView scroll=new ScrollView(getContext());
        scroll.setVerticalScrollBarEnabled(false);
        body=group(LinearLayout.VERTICAL);
        scroll.addView(body,-1,-2);
        LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-1,-2,1);
        lp.topMargin=dp(12);
        root.addView(scroll,lp);
        setContentView(root);
    }
    @Override public void show() {
        super.show();
        int width=getContext().getResources().getDisplayMetrics().widthPixels;
        getWindow().setLayout(Math.min(dp(540),width),expanded ? -1 : -2);
    }
    void onCancel(Runnable f){setOnCancelListener(d->f.run());}
    void onDismiss(Runnable f){setOnDismissListener(d->f.run());}
    private void append(LinearLayout parent,View v,int gap) {
        LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-1,-2);
        lp.topMargin=dp(gap);
        parent.addView(v,lp);
    }
    void add(View v,int gap){append(body,v,gap);}
    void fixed(View v,int gap){append(fixed,v,gap);}
    void note(String msg){
        TextView t=text(msg,14,400,SOFT);
        t.setLineSpacing(dp(3),1);
        add(t,10);
    }

    private TextView row(String icon,String label,String detail,View end,Runnable tap) {
        LinearLayout item=group(LinearLayout.HORIZONTAL);
        item.setMinimumHeight(dp(58));
        item.setPadding(0,dp(12),0,dp(12));
        touch(item,0,14);
        item.setOnClickListener(v->tap.run());
        int color="forget".equals(icon)?ROSE:INK;
        if(icon!=null) item.addView(mark(icon,color,22),dp(24),dp(26));
        LinearLayout labels=group(LinearLayout.VERTICAL);
        if(icon!=null) labels.setPaddingRelative(dp(15),0,dp(10),0);
        labels.addView(text(label,17,520,color),-1,-2);
        TextView sub=text(detail,14,400,SOFT);
        if(detail!=null && !detail.isEmpty()) append(labels,sub,4);
        item.addView(labels,new LinearLayout.LayoutParams(0,-2,1));
        item.addView(end);
        add(item,0);
        return sub;
    }
    TextView option(String icon,String label,String detail,Runnable tap){
        return row(icon,label,detail,mark("next",SOFT,18),tap);
    }
    void choice(String label,String detail,boolean selected,Runnable tap){
        ImageView indicator=mark("check",ROSE,22);
        if(!selected) indicator.setVisibility(View.INVISIBLE);
        row(null,label,detail,indicator,tap);
        body.getChildAt(body.getChildCount()-1).setSelected(selected);
    }
    void toggle(String icon,String label,String detail,boolean checked,Consumer<Boolean> action){
        CompoundButton sw=new CompoundButton(getContext()) {
            final Paint paint=new Paint(Paint.ANTI_ALIAS_FLAG);
            final android.animation.ValueAnimator slide=android.animation.ValueAnimator.ofFloat(0,1);
            float progress=checked?1:0;
            {
                setButtonDrawable((Drawable)null);
                setBackground(null);
                setMinimumWidth(dp(52));
                setMinimumHeight(dp(48));
                slide.setDuration(160);
                slide.addUpdateListener(a->{progress=(float)a.getAnimatedValue();invalidate();});
            }
            @Override public CharSequence getAccessibilityClassName(){return Switch.class.getName();}
            @Override public void setChecked(boolean value) {
                boolean changed=value!=isChecked();
                super.setChecked(value);
                if(changed && slide!=null){
                    slide.cancel();
                    slide.setFloatValues(progress,value?1f:0f);
                    slide.start();
                }
            }
            @Override protected void onDraw(Canvas c) {
                float x=getWidth()/2f,y=getHeight()/2f;
                paint.setColor(androidx.core.graphics.ColorUtils.blendARGB(0xff675960,ROSE,progress));
                c.drawRoundRect(x-dp(25),y-dp(15),x+dp(25),y+dp(15),dp(15),dp(15),paint);
                paint.setColor(androidx.core.graphics.ColorUtils.blendARGB(INK,PANEL,progress));
                float direction=getLayoutDirection()==View.LAYOUT_DIRECTION_RTL?-1:1;
                c.drawCircle(x+direction*(progress*2-1)*dp(10),y,dp(11),paint);
            }
        };
        sw.setChecked(checked);
        sw.setContentDescription(label);
        sw.setOnCheckedChangeListener((v,on)->action.accept(on));
        row(icon,label,detail,sw,sw::toggle);
    }
    void actions(String primary,Runnable onSave) {
        LinearLayout footer=group(LinearLayout.HORIZONTAL);
        for(boolean confirm:new boolean[]{false,true}){
            Button b=new Button(getContext());
            b.setText(confirm?primary:"Cancel");
            b.setTextColor(confirm?PANEL:INK);
            b.setAllCaps(false);
            b.setLetterSpacing(0);
            b.setTextSize(16);
            b.setTypeface(Typeface.create(Typeface.DEFAULT,620,false));
            b.setStateListAnimator(null);
            touch(b,confirm?ROSE:0x12ffffff,20);
            b.setMinimumHeight(dp(54));
            b.setOnClickListener(v->{if(confirm){dismiss();onSave.run();}else cancel();});
            LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(0,-2,1);
            if(confirm) lp.setMarginStart(dp(10));
            footer.addView(b,lp);
        }
        append(root,footer,18);
    }
}
